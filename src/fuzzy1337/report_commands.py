# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Bounded offline product report export; internal consumers of the existing owning stores."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import stat
import tarfile
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING, Never, TextIO

from fuzzy1337 import reporting
from fuzzy1337.adapters import EvidenceReference
from fuzzy1337.artifact_inputs import ReadArtifactFile
from fuzzy1337.evidence import (
    CheckStorageEntry,
    EvidenceError,
    EvidenceIntegrityError,
    LocalEvidenceStore,
)
from fuzzy1337.executors import LocalExecutionError
from fuzzy1337.jmeter_plan import MAX_JMETER_PLAN_BYTES, ParseSavedJMeterPlan
from fuzzy1337.jmeter_report import MAX_JMETER_SOURCE_BYTES, ParseSavedJMeter
from fuzzy1337.model import (
    CanonicalModelJson,
    LocalModelStore,
    ModelState,
    Relation,
    SecurityObject,
)
from fuzzy1337.report_formats import RenderHtml, SerializeJson, SerializeJunit, SerializeSarif
from fuzzy1337.reporting import MAX_REPORT_BYTES, ReportSnapshot, VerifyReportEvidence
from fuzzy1337.scope import LocalScopeStore
from fuzzy1337.workspace import (
    LocalWorkspaceStore,
    StoragePathInfo,
    SyncStorageDirectory,
    WorkspaceState,
)

if TYPE_CHECKING:
    from fuzzy1337.browser_journey import _SavedBrowserJourneyReview

MAX_EXPORT_ACQUISITIONS = 1024
MAX_EXPORT_BLOBS = 1024
MAX_EXPORT_BLOB_BYTES = 32 * 1024 * 1024
MAX_EXPORT_EVIDENCE_BYTES = 128 * 1024 * 1024
MAX_EXPORT_SCOPES = 256
_JMETER_VERSION = re.compile(r"[0-9]{1,5}(?:\.[0-9]{1,5}){1,2}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_MAX_DECLARED_REQUESTS = 100_000


class ReportFailure(RuntimeError):
    """Carry a fixed consumer diagnostic without rejected arguments or exception text."""

    def __init__(self, kind: str, status: int = 4, *, published: bool = False) -> None:
        """Retain a trusted category and confirmed publication state for terminal presentation.

        Args:
            kind: Fixed diagnostic category, never rejected arguments or exception text.
            status: Command exit status for this failure.
            published: Whether the selected complete output was already atomically linked.
        """

        super().__init__(kind)
        self.kind = kind
        self.status = status
        self.published = published


class ReportArgumentParser(argparse.ArgumentParser):
    """Preserve argparse grammar while replacing diagnostics that echo rejected argument values."""

    def Error(self, message: str) -> Never:
        """Reject configuration with a fixed category; the framework message stays unretained.

        Args:
            message: Unretained argparse diagnostic that may contain rejected argument values.

        Returns:
            Never returns; configuration fails without rendering framework diagnostic text.
        """

        raise ReportFailure("configuration", 2)

    # argparse requires its callback spelling; authored methods retain house-style names.
    error = Error


class BoundedReportEvidenceStore(LocalEvidenceStore):
    """Add only consumer read quotas; ownership, parsing and byte integrity remain in the store."""

    def __init__(self, root: Path) -> None:
        """Retain one existing owning store and an invocation-local distinct-byte budget.

        Args:
            root: Existing physical workspace evidence root.
        """

        super().__init__(root)
        self.seen: dict[str, int] = {}
        self._seenBytes = 0

    def Check(self, reference: EvidenceReference) -> None:
        """Bound actual stored bytes before any owning raw read, without following input links.

        Args:
            reference: Owned canonical content reference whose actual stored size is checked.
        """

        if reference.locator != f"blobs/sha256/{reference.sha256}":
            raise EvidenceIntegrityError("report evidence must use its canonical content address")

        path = self.StoragePath(("blobs", "sha256", reference.sha256))
        metadata = CheckStorageEntry(path, directory=False)

        if metadata.st_nlink != 1 or metadata.st_size != reference.size_bytes:
            raise EvidenceIntegrityError("report evidence size or physical ownership differs")

        if metadata.st_size > MAX_EXPORT_BLOB_BYTES:
            raise ReportFailure("limit")

        priorSize = self.seen.get(reference.sha256)
        proposedCount = len(self.seen) + (priorSize is None)
        proposedBytes = self._seenBytes - (priorSize or 0) + metadata.st_size

        if proposedCount > MAX_EXPORT_BLOBS or proposedBytes > MAX_EXPORT_EVIDENCE_BYTES:
            raise ReportFailure("limit")

        self.seen[reference.sha256] = metadata.st_size
        self._seenBytes = proposedBytes

    def Read(self, reference: EvidenceReference) -> bytes:
        """Apply quotas to direct reads and the owner's Get path before delegating verification.

        Args:
            reference: Owned reference reached directly or through an acquisition manifest.

        Returns:
            Original bytes after the existing owner verifies their exact length and digest.
        """

        self.Check(reference)

        return super().Read(reference)


@dataclass(frozen=True, slots=True)
class ReportInput:
    """Pin one owner-read workspace/model projection without another authoritative store."""

    workspace: WorkspaceState
    report: ReportSnapshot
    _pinnedSnapshotDigest: str | None = field(default=None, init=False, repr=False, compare=False)
    _checkedModelEvidenceReferenceCount: int | None = field(
        default=None, init=False, repr=False, compare=False,
    )

    def PinSnapshotDigest(self) -> str:
        """Retain this immutable report's canonical digest for the publication check.

        Returns:
            The exact selected report digest retained for the final source comparison.
        """

        digest = self.report.SnapshotDigest()
        object.__setattr__(self, "_pinnedSnapshotDigest", digest)

        return digest


def OpenSavedReportModel(root: Path) -> ModelState:
    """Classify out-of-range saved model values as input integrity failures.

    Args:
        root: Existing owner workspace containing the selected saved model.

    Returns:
        The unchanged model reopened through its owning store.

    Raises:
        ReportFailure: A stored value cannot be represented by the model reader.
    """

    try:
        return LocalModelStore(root).Open()

    except OverflowError as error:
        raise ReportFailure("integrity") from error


def OpenReportInput(root: Path) -> ReportInput:
    """Reopen retained acquisitions/context before verifying the exact saved model projection.

    Args:
        root: Explicit existing physical workspace selected for this invocation.

    Returns:
        Owner-read workspace and byte-verified report of its exact saved model.
    """

    workspace = LocalWorkspaceStore(root).Open()
    state = OpenSavedReportModel(root)
    report = ReportSnapshot(state)
    evidence = BoundedReportEvidenceStore(root / "evidence")
    scopes = set(workspace.scope_references)
    pendingReferences: dict[EvidenceReference, None] = {}
    deferredFailure = None

    if len(workspace.evidence_record_references) > MAX_EXPORT_ACQUISITIONS:
        raise ReportFailure("limit")

    try:
        # Charge direct references first so acquisitions share the original quota order.
        for reference in workspace.evidence_references:
            evidence.Check(reference)
            pendingReferences[reference] = None

        for recordId in workspace.evidence_record_references:
            record = evidence.Get(recordId)
            pendingReferences.pop(record.reference, None)

            if record.provenance.workspace_id != workspace.workspace_id:
                raise EvidenceIntegrityError("report acquisition belongs to a different workspace")

            scopes.add(record.provenance.scope_reference)

    except ReportFailure as error:
        # An earlier direct byte failure can still take precedence over a quota error.
        deferredFailure = error

    for reference in pendingReferences:
        evidence.Read(reference)

    if deferredFailure is not None:
        raise deferredFailure

    entities: tuple[SecurityObject | Relation, ...] = (*state.objects, *state.relations)

    for entity in entities:
        scopes.update(record.scope_reference for record in entity.provenance)

    scopes.update(item.provenance.scope_reference for item in state.observations)

    if len(scopes) > MAX_EXPORT_SCOPES:
        raise ReportFailure("limit")

    scopeStore = LocalScopeStore(root)

    for scopeReference in sorted(scopes):
        if not scopeReference.startswith("scope:"):
            raise ValueError("report scope must name an existing workspace-local scope")

        scopeStore.Open(scopeReference[6:])

    references = report.EvidenceReferences()

    for reference in references:
        evidence.Check(reference)

    # The immutable references are quota-checked before this owner's second read path.
    # Its own size check also rejects growth before loading bytes, without claiming live freshness.
    verified = VerifyReportEvidence(report, root)
    original = ReportInput(workspace, verified)

    if verified.state is report.state:
        object.__setattr__(original, "_checkedModelEvidenceReferenceCount", len(references))

    return original


def RequireReportPath(path: Path) -> Path:
    """Accept one finite explicit path without traversal or control-bearing components.

    Args:
        path: Explicit input or output path, never inferred from shell context.

    Returns:
        Absolute selected path after configuration validation.
    """

    value = str(path)

    if ".." in path.parts or len(value.encode("utf-8")) > 4096 or any(
        ord(character) < 32 or ord(character) == 127 for character in value
    ):
        raise ReportFailure("configuration", 2)

    return path.absolute()


def ReportOutputPath(destination: Path, root: Path | None = None) -> Path:
    """Require a new output in an existing physical parent outside any supplied source workspace.

    Args:
        destination: Explicit new output filename whose physical parent already exists.
        root: Optional source workspace boundary in which derived output is forbidden.

    Returns:
        Validated absolute destination without creating or replacing any file.
    """

    destination = RequireReportPath(destination)
    sourceMetadata = None

    if root is not None:
        sourceMetadata = StoragePathInfo(root)

        if (
            sourceMetadata is None or not stat.S_ISDIR(sourceMetadata.st_mode)
            or sourceMetadata.st_ino <= 0 or destination.is_relative_to(root)
        ):
            raise ReportFailure("configuration", 2)

    for directory in (*reversed(destination.parent.parents), destination.parent):
        metadata = StoragePathInfo(directory)

        if (
            metadata is None or not stat.S_ISDIR(metadata.st_mode) or metadata.st_ino <= 0
            or (sourceMetadata is not None and os.path.samestat(sourceMetadata, metadata))
        ):
            raise ReportFailure("configuration", 2)

    if StoragePathInfo(destination) is not None:
        raise ReportFailure("configuration", 2)

    return destination


def ConfirmReportPublication(destination: Path, owned_metadata: os.stat_result | None) -> bool:
    """Confirm a lost link acknowledgement using only the original private file's identity.

    Args:
        destination: Selected output inspected without following links or reparse points.
        owned_metadata: Original fstat identity of the completely written private file.

    Returns:
        True only for the same physical regular file and size; equal foreign bytes do not count.
        Missing, unsafe or unreadable metadata cannot confirm a publication.
    """

    if owned_metadata is None or owned_metadata.st_ino <= 0:
        return False

    try:
        observed = StoragePathInfo(destination)

    except (OSError, ValueError):
        return False

    return (
        observed is not None and stat.S_ISREG(observed.st_mode)
        and os.path.samestat(owned_metadata, observed)
        and owned_metadata.st_size == observed.st_size
    )


def CheckReportSnapshot(root: Path, original: ReportInput) -> None:
    """Compare once before publication rather than substituting a newer saved model or scope.

    Args:
        root: Explicit existing workspace reopened through its owners.
        original: Previously owner-read workspace/model projection selected for export.
    """

    workspace = LocalWorkspaceStore(root).Open()
    state = OpenSavedReportModel(root)

    if workspace != original.workspace:
        raise ReportFailure("input-changed")

    if not isinstance(state, ModelState):
        raise ValueError("report state must be a ModelState")

    # The recheck has no reference bindings. Use the same bytes for the model limit and digest.
    snapshotBytes = CanonicalModelJson(state.ToDict())

    if len(snapshotBytes) > reporting.MAX_MODEL_BYTES:
        raise ValueError("report model exceeds the canonical snapshot byte limit")

    if hashlib.sha256(snapshotBytes).hexdigest() != (
        original._pinnedSnapshotDigest or original.report.SnapshotDigest()
    ):
        raise ReportFailure("input-changed")


def PublishReport(destination: Path, payload: bytes, *,
                  onConfirmed: Callable[[], None] | None = None) -> None:
    """Publish complete selected bytes without clobbering, retaining post-link failure truth.

    Args:
        destination: Validated new selected file in an existing physical parent.
        payload: Complete bounded report bytes serialized before publication.
        onConfirmed: Optional caller acknowledgement recorded after directory synchronization.
    """

    temporary: Path | None = None
    published = False
    ownedMetadata: os.stat_result | None = None

    try:
        with tempfile.NamedTemporaryFile(mode="wb", prefix=".1337-report-", suffix=".pending",
                                         dir=destination.parent, delete=False) as stream:
            temporary = Path(stream.name)

            if stream.write(payload) != len(payload):
                raise OSError("report temporary write was incomplete")

            stream.flush()
            os.fsync(stream.fileno())
            ownedMetadata = os.fstat(stream.fileno())

        os.link(temporary, destination)
        published = True
        temporary.unlink()
        temporary = None
        SyncStorageDirectory(destination.parent)

        if onConfirmed is not None:
            onConfirmed()

    except KeyboardInterrupt as error:
        if not published:
            published = ConfirmReportPublication(destination, ownedMetadata)

        raise ReportFailure("interrupted", 130, published=published) from error

    except OSError as error:
        if not published:
            published = ConfirmReportPublication(destination, ownedMetadata)

        raise ReportFailure("publication", published=published) from error

    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)

            except KeyboardInterrupt as error:
                raise ReportFailure("interrupted", 130, published=published) from error

            except OSError as error:
                raise ReportFailure("publication", published=published) from error


def ReportParser() -> argparse.ArgumentParser:
    """Declare one explicit export command; output format and new filename are always required.

    Returns:
        Parser that rejects invalid configuration without retaining rejected arguments.
    """

    parser = ReportArgumentParser(
        prog="1337 report", add_help=False,
        epilog=("For JMeter, see 1337 report jmeter-summary --help, "
                "1337 report jmeter-plan --help, or 1337 report jmeter-run --help. "
                "For browser QA, see 1337 report browser-journey --help, "
                "1337 report browser-journey-review --help or "
                "1337 report browser-journey-compare --help."),
    )
    parser.add_argument("action", choices=("export",))
    parser.add_argument("workspace", type=Path)
    parser.add_argument("--format", choices=("json", "sarif", "html", "junit"), required=True)
    parser.add_argument("--output", type=Path, required=True)

    return parser


def RunJMeterReport(arguments: Sequence[str], output: TextIO, *, jsonOutput: bool,
                    reviewPlan: bool = False) -> int:
    """Publish an offline review of exactly one digest-pinned saved JMeter source.

    Args:
        arguments: Explicit local source, content pin, declared provenance and new output path.
        output: Caller-owned terminal stream for fixed outcomes and safe digests.
        jsonOutput: Emit a machine-readable command outcome instead of terminal prose.
        reviewPlan: Review a saved JMX plan instead of summarizing a saved samples export.

    Returns:
        Product exit status for completed publication, configuration, failure or interruption.
    """

    action = "jmeter-plan" if reviewPlan else "jmeter-summary"
    parser = ReportArgumentParser(prog=f"1337 report {action}", add_help=False)
    parser.add_argument("source", metavar="plan" if reviewPlan else "samples", type=Path)
    parser.add_argument("--sha256", required=True, help="SHA-256 of the supplied bytes.")
    parser.add_argument("--output", required=True, type=Path)

    if not reviewPlan:
        parser.add_argument("--jmeter-version", required=True)
        parser.add_argument("--plan-sha256", required=True)
        parser.add_argument("--declared-outcome", required=True,
                            choices=("completed", "partial", "cancelled", "failed", "unknown"))
        parser.add_argument("--request-limit", required=True, type=int)

    if "--help" in arguments or "-h" in arguments:
        parser.print_help(file=output)

        return 0

    outcome: dict[str, object] = {
        "schema_version": 1, "command": "report." + action, "status": "failed",
        "source_sha256": None, "report_sha256": None, "size_bytes": None,
        "output_published": False, "run_completeness": "not-assessed", "failure": None,
    }
    status = 4
    phase = "configuration"

    try:
        options = parser.parse_args(arguments)

        if _SHA256.fullmatch(options.sha256) is None or (not reviewPlan and (
            _SHA256.fullmatch(options.plan_sha256) is None
            or _JMETER_VERSION.fullmatch(options.jmeter_version) is None
            or not 1 <= options.request_limit <= _MAX_DECLARED_REQUESTS
        )):
            raise ReportFailure("configuration", 2)

        source = RequireReportPath(options.source)
        destination = ReportOutputPath(options.output)
        phase = "integrity"

        with BytesIO() as buffer:
            original = ReadArtifactFile(
                source, "saved-jmeter.jmx" if reviewPlan else "saved-jmeter.csv", buffer,
                max_bytes=MAX_JMETER_PLAN_BYTES if reviewPlan else MAX_JMETER_SOURCE_BYTES,
            )

            if original.sha256 != options.sha256:
                raise ReportFailure("integrity")

            raw = buffer.getvalue()
            facts = ParseSavedJMeterPlan(raw) if reviewPlan else ParseSavedJMeter(raw)

        outcome["source_sha256"] = original.sha256
        report: dict[str, object] = {
            "schema_version": 1, "run_completeness": "not-assessed",
            "source": {"sha256": original.sha256, "size_bytes": original.size_bytes},
        }

        if reviewPlan:
            report.update(kind="jmeter-plan-review", plan_facts=facts)

        else:
            report.update(kind="jmeter-sample-summary", sample_facts=facts, operator_declaration={
                "provider_version": options.jmeter_version, "plan_sha256": options.plan_sha256,
                "run_outcome": options.declared_outcome, "request_limit": options.request_limit,
            })

        payload = json.dumps(report, sort_keys=True, allow_nan=False,
                             separators=(",", ":")).encode("utf-8") + b"\n"
        outcome.update({"report_sha256": hashlib.sha256(payload).hexdigest(),
                        "size_bytes": len(payload)})
        phase = "publication"
        PublishReport(destination, payload)
        outcome.update({"status": "completed", "output_published": True})
        status = 0

    except ReportFailure as error:
        outcome.update({"failure": error.kind, "output_published": error.published})
        status = error.status

    except (OSError, ValueError):
        outcome["failure"] = phase
        status = 2 if phase == "configuration" else 4

    except KeyboardInterrupt:
        outcome["failure"] = "interrupted"
        status = 130

    if jsonOutput:
        output.write(json.dumps(outcome, sort_keys=True, allow_nan=False) + "\n")

    elif status:
        label = "plan review" if reviewPlan else "summary"
        output.write(f"Saved JMeter {label} failed: {outcome['failure']}.\n")

    elif reviewPlan:
        output.write("Exported saved JMeter plan facts. Run completeness was not assessed.\n")

    else:
        output.write("Exported saved JMeter sample facts. Run completeness was not assessed.\n")

    output.flush()

    return status


def RunJMeterFixtureReport(arguments: Sequence[str], output: TextIO, *, jsonOutput: bool) -> int:
    """Run a local QA fixture and publish its result receipt without overwriting.

    Args:
        arguments: Explicit plan pin, pinned provider archive, evidence directory and consent.
        output: Caller-owned terminal stream for fixed outcomes and safe digests.
        jsonOutput: Emit a machine-readable command outcome instead of terminal prose.

    Returns:
        Zero on a complete run, two for configuration, four for failure or 130 for cancellation.
    """

    from fuzzy1337.jmeter_run import JMeterRunError, RunOwnedJMeter

    parser = ReportArgumentParser(prog="1337 report jmeter-run", add_help=False)
    parser.add_argument("plan", type=Path)
    parser.add_argument("--sha256", required=True, help="SHA-256 of the supplied JMX bytes.")
    parser.add_argument("--provider-archive", required=True, type=Path)
    parser.add_argument("--evidence-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--confirm-owned-fixture", required=True, action="store_true")

    if "--help" in arguments or "-h" in arguments:
        parser.print_help(file=output)

        return 0

    outcome: dict[str, object] = {
        "schema_version": 1, "command": "report.jmeter-run", "status": "failed",
        "receipt_sha256": None, "published": False, "run": None, "failure": None,
    }
    phase = "configuration"
    status = 4

    try:
        options = parser.parse_args(arguments)

        if not 1 <= options.timeout <= 60 or _SHA256.fullmatch(options.sha256) is None:
            raise ReportFailure("configuration", 2)

        path = RequireReportPath(options.plan)
        provider = RequireReportPath(options.provider_archive)
        evidence = LocalEvidenceStore(RequireReportPath(options.evidence_dir))
        destination = ReportOutputPath(options.output, evidence.root)
        phase = "plan-integrity"

        with BytesIO() as original:
            selected = ReadArtifactFile(path, "owned-plan.jmx", original,
                                        max_bytes=MAX_JMETER_PLAN_BYTES)

            if selected.sha256 != options.sha256:
                raise ReportFailure("plan-integrity")

            raw = original.getvalue()
            ParseSavedJMeterPlan(raw)

        phase = "execution"
        receipt = asyncio.run(RunOwnedJMeter(
            raw, provider, evidence, timeout=options.timeout,
            confirmed=options.confirm_owned_fixture,
        ))
        outcome.update(run=receipt, status=receipt["outcome"])
        payload = json.dumps(receipt, sort_keys=True, allow_nan=False,
                             separators=(",", ":")).encode("utf-8") + b"\n"
        phase = "publication"
        PublishReport(destination, payload)
        outcome.update(published=True, receipt_sha256=hashlib.sha256(payload).hexdigest())
        status = {"completed": 0, "cancelled": 130}.get(str(receipt["outcome"]), 4)

    except ReportFailure as error:
        outcome.update(failure=error.kind, published=error.published)
        status = error.status

    except JMeterRunError as error:
        outcome["failure"] = str(error)

    except (OSError, ValueError, LocalExecutionError, EvidenceError, tarfile.TarError):
        outcome["failure"] = phase
        status = 2 if phase == "configuration" else 4

    except KeyboardInterrupt:
        outcome.update(status="cancelled", failure="interrupted")
        status = 130

    if jsonOutput:
        output.write(json.dumps(outcome, sort_keys=True, allow_nan=False) + "\n")

    else:
        result = outcome["failure"] or outcome["status"]
        output.write(f"Owned JMeter fixture result: {result}.\n")

    output.flush()

    return status


def RunBrowserJourneyReport(
    arguments: Sequence[str], output: TextIO, *, jsonOutput: bool,
) -> int:
    """Verify one selected journey plan and publish its owned QA invocation receipt.

    Args:
        arguments: Command-line arguments for the selected report.
        output: Stream for command output.
        jsonOutput: Whether to format command output as JSON.

    Returns:
        Command exit status.
    """

    from fuzzy1337.browser_journey import BrowserJourneyError, RunOwnedBrowserJourney
    from fuzzy1337.journeys import MAX_JOURNEY_BYTES

    parser = ReportArgumentParser(prog="1337 report browser-journey", add_help=False)
    parser.add_argument("plan", type=Path)
    parser.add_argument("--sha256", required=True, help="SHA-256 of the supplied journey plan.")
    parser.add_argument("--evidence-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--confirm-owned-fixture", required=True, action="store_true")

    if "--help" in arguments or "-h" in arguments:
        parser.print_help(file=output)

        return 0

    result: dict[str, object] = {
        "schema_version": 1, "command": "report.browser-journey", "status": "failed",
        "published": False, "receipt_sha256": None, "failure": None,
    }
    phase = "configuration"
    status = 4

    try:
        options = parser.parse_args(arguments)

        if _SHA256.fullmatch(options.sha256) is None:
            raise ReportFailure("configuration", 2)

        source = RequireReportPath(options.plan)
        root = RequireReportPath(options.evidence_dir)
        destination = ReportOutputPath(options.output, root)
        phase = "plan-integrity"

        with BytesIO() as buffer:
            original = ReadArtifactFile(source, "journey-plan.json", buffer,
                                        max_bytes=MAX_JOURNEY_BYTES)

            if original.sha256 != options.sha256:
                raise ReportFailure("plan-integrity")

            raw = buffer.getvalue()

        phase = "execution"
        receipt = asyncio.run(RunOwnedBrowserJourney(
            raw, LocalEvidenceStore(root), confirmed=options.confirm_owned_fixture,
        ))
        phase = "publication"
        payload = json.dumps(receipt, sort_keys=True, allow_nan=False,
                             separators=(",", ":")).encode() + b"\n"
        PublishReport(destination, payload)
        outcome = str(receipt["outcome"])
        result.update(status=outcome, published=True,
                      receipt_sha256=hashlib.sha256(payload).hexdigest())
        status = {"completed": 0, "cancelled": 130}.get(outcome, 4)

    except BrowserJourneyError as error:
        result["failure"] = str(error)

    except ReportFailure as error:
        result.update(failure=error.kind, published=error.published)
        status = error.status

    except (OSError, ValueError, LocalExecutionError, EvidenceError):
        result["failure"] = phase
        status = 2 if phase == "configuration" else 4

    except KeyboardInterrupt:
        result.update(status="cancelled", failure="interrupted")
        status = 130

    if jsonOutput:
        output.write(json.dumps(result, sort_keys=True, allow_nan=False) + "\n")

    else:
        output.write(f"Owned browser fixture result: {result['failure'] or result['status']}.\n")

    output.flush()

    return status


def _OpenBrowserJourneyReview(
    receiptPath: Path, receiptDigest: str, evidencePath: Path,
) -> _SavedBrowserJourneyReview:
    """Verify one selected receipt and translate local read failures into fixed categories."""

    from fuzzy1337.browser_journey import MAX_RECEIPT_BYTES, _ReviewSavedBrowserJourney

    phase = "receipt-integrity"

    try:
        source = RequireReportPath(receiptPath)
        root = RequireReportPath(evidencePath)

        with BytesIO() as buffer:
            selected = ReadArtifactFile(source, "browser-qa-receipt.json", buffer,
                                        max_bytes=MAX_RECEIPT_BYTES)

            if selected.sha256 != receiptDigest:
                raise ReportFailure(phase)

            phase = "evidence-integrity"

            return _ReviewSavedBrowserJourney(buffer.getvalue(), LocalEvidenceStore(root))

    except (OSError, ValueError, EvidenceError, KeyError, TypeError, RecursionError):
        raise ReportFailure(phase) from None


def _RunBrowserJourneyReview(
    arguments: Sequence[str], output: TextIO, *, jsonOutput: bool,
) -> int:
    """Verify a saved owned QA receipt without operating its browser or fixture."""

    parser = ReportArgumentParser(prog="1337 report browser-journey-review", add_help=False)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--sha256", required=True, help="SHA-256 of the saved QA receipt.")
    parser.add_argument("--evidence-dir", required=True, type=Path)

    if "--help" in arguments or "-h" in arguments:
        parser.print_help(file=output)

        return 0

    result: dict[str, object] = {
        "schema_version": 1, "command": "report.browser-journey-review", "status": "failed",
        "failure": None,
    }
    status = 4

    try:
        options = parser.parse_args(arguments)

        if _SHA256.fullmatch(options.sha256) is None:
            raise ReportFailure("configuration", 2)

        review = _OpenBrowserJourneyReview(options.receipt, options.sha256, options.evidence_dir)
        result.update(review.summary)
        result["status"] = "verified"
        status = 0

    except ReportFailure as error:
        result["failure"] = error.kind
        status = error.status

    except KeyboardInterrupt:
        result.update(status="cancelled", failure="interrupted")
        status = 130

    if jsonOutput:
        output.write(json.dumps(result, sort_keys=True, allow_nan=False) + "\n")

    elif status == 0:
        output.write(f"Saved browser QA outcome: {result['run_outcome']}. "
                     f"Termination: {result['termination']}. "
                     f"Verified originals: {result['verified_originals']}. "
                     f"Fixture HTTP statuses: {result['fixture_response_statuses']}.\n")

    else:
        output.write(f"Saved browser QA verification failed: {result['failure']}.\n")

    output.flush()

    return status


def _RunBrowserJourneyCompare(
    arguments: Sequence[str], output: TextIO, *, jsonOutput: bool,
) -> int:
    """Compare two independently selected saved QA runs using their verified summaries."""

    parser = ReportArgumentParser(prog="1337 report browser-journey-compare", add_help=False)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)

    for side in ("baseline", "candidate"):
        parser.add_argument(f"--{side}-sha256", required=True,
                            help=f"SHA-256 of the saved {side} QA receipt.")
        parser.add_argument(f"--{side}-evidence-dir", required=True, type=Path)

    if "--help" in arguments or "-h" in arguments:
        parser.print_help(file=output)

        return 0

    result: dict[str, object] = {
        "schema_version": 1, "command": "report.browser-journey-compare", "status": "failed",
        "failure": None, "failed_side": None,
    }
    status = 4
    failedSide: str | None = None

    try:
        options = parser.parse_args(arguments)

        if not all(_SHA256.fullmatch(digest)
                   for digest in (options.baseline_sha256, options.candidate_sha256)):
            raise ReportFailure("configuration", 2)

        failedSide = "baseline"
        baseline = _OpenBrowserJourneyReview(options.baseline, options.baseline_sha256,
                                             options.baseline_evidence_dir)
        failedSide = "candidate"
        candidate = _OpenBrowserJourneyReview(options.candidate, options.candidate_sha256,
                                              options.candidate_evidence_dir)
        failedSide = None

        if baseline.runId == candidate.runId:
            raise ReportFailure("same-run")

        if (baseline.originalPlanSha256 != candidate.originalPlanSha256
            or baseline.requestLimit != candidate.requestLimit):
            raise ReportFailure("incomparable-runs")

        changed = [key for key, value in baseline.summary.items()
                   if value != candidate.summary[key]]
        result.update(status="verified", changed_fields=changed,
                      baseline=baseline.summary, candidate=candidate.summary)
        status = 0

    except ReportFailure as error:
        result.update(failure=error.kind, failed_side=failedSide)
        status = error.status

    except KeyboardInterrupt:
        result.update(status="cancelled", failure="interrupted")
        status = 130

    if jsonOutput:
        output.write(json.dumps(result, sort_keys=True, allow_nan=False) + "\n")

    elif status == 0:
        output.write(f"Saved browser QA comparison verified. "
                     f"Changed fields: {', '.join(changed) or 'none'}.\n")

        for side, summary in (("Baseline", baseline.summary), ("Candidate", candidate.summary)):
            output.write(f"{side}: {summary['run_outcome']} ({summary['termination']}). "
                         f"Fixture HTTP statuses: {summary['fixture_response_statuses']}. "
                         f"Verified originals: {summary['verified_originals']}. "
                         f"Browser observation verified: "
                         f"{summary['browser_observation_verified']}.\n")

    else:
        sideLabel = f" ({failedSide})" if failedSide else ""
        output.write(f"Saved browser QA comparison failed{sideLabel}: {result['failure']}.\n")

    output.flush()

    return status


def RunReportCommands(
    arguments: Sequence[str], output: TextIO, *, json_output: bool = False,
) -> int:
    """Dispatch offline report publication and render only a safe command outcome.

    Args:
        arguments: Explicit product action, selected saved input and new output path.
        output: Caller-owned terminal stream; report bytes go only to the selected output file.
        json_output: Emit a schema-v1 outcome instead of concise human presentation.

    Returns:
        Zero for completed publication, two for invalid configuration, four for a processing
        failure, or 130 for interruption. Source outcomes never control publication status.
    """

    if arguments and arguments[0] in {"jmeter-summary", "jmeter-plan"}:
        return RunJMeterReport(arguments[1:], output, jsonOutput=json_output,
                               reviewPlan=arguments[0] == "jmeter-plan")

    if arguments and arguments[0] == "jmeter-run":
        return RunJMeterFixtureReport(arguments[1:], output, jsonOutput=json_output)

    if arguments and arguments[0] == "browser-journey":
        return RunBrowserJourneyReport(arguments[1:], output, jsonOutput=json_output)

    if arguments and arguments[0] == "browser-journey-review":
        return _RunBrowserJourneyReview(arguments[1:], output, jsonOutput=json_output)

    if arguments and arguments[0] == "browser-journey-compare":
        return _RunBrowserJourneyCompare(arguments[1:], output, jsonOutput=json_output)

    parser = ReportParser()

    if "--help" in arguments or "-h" in arguments:
        parser.print_help(file=output)

        return 0

    outcome: dict[str, object] = {
        "schema_version": 1, "command": "report.export", "status": "failed",
        "format": None, "model_revision": None, "snapshot_sha256": None,
        "report_sha256": None, "size_bytes": None, "output_published": False,
        "scan_completeness": "not-assessed", "verified_retained_acquisitions": None,
        "checked_model_evidence_references": None, "failure": None,
    }
    status = 4
    phase = "integrity"

    try:
        options = parser.parse_args(arguments)
        outcome["format"] = options.format
        phase = "configuration"
        root = RequireReportPath(options.workspace)
        metadata = StoragePathInfo(root)

        if metadata is None or not stat.S_ISDIR(metadata.st_mode):
            raise ReportFailure("configuration", 2)

        phase = "configuration"
        destination = ReportOutputPath(options.output, root)
        phase = "integrity"
        original = OpenReportInput(root)
        checkedEvidenceCount = original._checkedModelEvidenceReferenceCount
        outcome.update({
            "model_revision": original.report.state.revision,
            "snapshot_sha256": original.PinSnapshotDigest(),
            "verified_retained_acquisitions": len(original.workspace.evidence_record_references),
            "checked_model_evidence_references": (
                checkedEvidenceCount if checkedEvidenceCount is not None
                else len(original.report.EvidenceReferences())
            ),
        })
        phase = "rendering"

        if options.format == "html":
            payload = RenderHtml(original.report)

        elif options.format == "junit":
            payload = SerializeJunit(original.report)

        else:
            payload = SerializeJson(original.report) if options.format == "json" else (
                SerializeSarif(original.report)
            )

        if len(payload) > MAX_REPORT_BYTES:
            raise ReportFailure("limit")

        outcome.update({"report_sha256": hashlib.sha256(payload).hexdigest(),
                        "size_bytes": len(payload)})
        phase = "integrity"
        CheckReportSnapshot(root, original)
        phase = "publication"
        PublishReport(destination, payload)
        outcome.update({"status": "completed", "output_published": True})
        status = 0

    except ReportFailure as error:
        outcome.update({"failure": error.kind, "output_published": error.published})
        status = error.status

    except (EvidenceError, OSError, ValueError, TypeError, RecursionError):
        outcome["failure"] = phase
        status = 2 if phase == "configuration" else 4

    except KeyboardInterrupt:
        outcome["failure"] = "interrupted"
        status = 130

    except Exception:
        outcome["failure"] = "internal"
        status = 4

    if json_output:
        output.write(json.dumps(outcome, sort_keys=True, allow_nan=False) + "\n")

    elif status:
        output.write(f"Report export failed: {outcome['failure']}.\n")

    else:
        output.write(f"Exported {str(outcome['format']).upper()} report from model revision "
                     f"{outcome['model_revision']}; scan completeness was not assessed.\n")

    output.flush()

    return status
