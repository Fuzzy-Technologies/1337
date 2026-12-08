# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Explicit original-response acquisition, separate offline header checks and known replay."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from collections.abc import Sequence
from io import BytesIO
from pathlib import Path
from typing import TextIO, cast
from urllib.parse import urlsplit

from fuzzy1337.adapters import SerializeContract
from fuzzy1337.artifact_inputs import ReadArtifactFile
from fuzzy1337.evidence import EvidenceError, RequireEvidenceDigest
from fuzzy1337.intel_references import ReferenceFields
from fuzzy1337.intelligence import BoundedJson, IntelligenceArray, IntelligenceObject
from fuzzy1337.jobs import JobEvent
from fuzzy1337.nucleiscan import ReadNucleiPolicy
from fuzzy1337.owned_response_workflow import (
    OwnedResponseAuthorityDeniedError,
    PlanOwnedResponseCapture,
    ReplayOwnedResponse,
    RunOwnedResponseCapture,
)
from fuzzy1337.policy import ImpactPolicy, PolicyDenialReason, PolicyDeniedError
from fuzzy1337.scan_commands import ProductArgumentParser, WriteJson
from fuzzy1337.workspace import WorkspaceBusyError, WorkspaceConflictError

MAX_RESPONSE_REVIEW_BYTES = 512 * 1024


def ResponseParser() -> ProductArgumentParser:
    """Declare distinct capture, PASSIVE header check and historical replay operations.

    Returns:
        Finite response namespace parser preserving all other existing command contracts.
    """

    parser = ProductArgumentParser(prog="1337 response")
    actions = parser.add_subparsers(dest="action", required=True)
    capture = actions.add_parser("capture", help="Capture one reviewed owned original response.")
    capture.add_argument("workspace", type=Path)
    capture.add_argument("--target", required=True)
    capture.add_argument("--scope", required=True)
    capture.add_argument("--owner", required=True)
    capture.add_argument("--policy", type=Path, required=True)
    capture.add_argument("--approve-safe-response-capture", action="store_true")
    capture.add_argument("--plan", action="store_true")
    capture.add_argument("--events-json", action="store_true")
    replay = actions.add_parser("replay", help="Verify known original receipt offline; no Save.")
    replay.add_argument("workspace", type=Path)
    replay.add_argument("--receipt", required=True)
    headers = actions.add_parser("check-headers",
        help="Assess acknowledged original headers offline.")
    headers.add_argument("workspace", type=Path)
    headers.add_argument("--receipt", required=True)
    headers.add_argument("--target", required=True)
    headers.add_argument("--scope", required=True)
    headers.add_argument("--owner", required=True)
    headers.add_argument("--policy", type=Path, required=True)
    headers.add_argument("--analysis-reference", required=True)
    headers.add_argument("--approve-passive-header-check", action="store_true")
    headerReplay = actions.add_parser("replay-headers",
        help="Verify a retained original-header assessment offline; no Save.")
    headerReplay.add_argument("workspace", type=Path)
    headerReplay.add_argument("--assessment", required=True)
    posture = actions.add_parser("review-posture", help="Review one saved response observation.")
    posture.add_argument("observation", type=Path,
        help="Saved JSON for the redirect, session, session-url, session-form or cache profile.")
    posture.add_argument("--session-workspace", type=Path,
        help="Existing workspace holding the selected structural GET request template.")
    posture.add_argument("--request-template",
        help="Exact recorded request digest for the selected session-form or session document.")
    comparison = actions.add_parser("compare-posture",
        help="Compare posture across two saved response observations.")
    comparison.add_argument("baseline", type=Path)
    comparison.add_argument("candidate", type=Path)
    comparison.add_argument("--output-html", type=Path, action="append",
        help="Publish a standalone comparison to one new file. Specify at most once.")
    scan = actions.add_parser("scan-saved",
        help="Assess selected saved responses and retain redacted findings and reports.")
    scan.add_argument("output_root", type=Path)
    scan.add_argument("observations", type=Path, nargs="+")
    fallback = actions.add_parser("review-fallback", help="Compare retained response receipts.")
    fallback.add_argument("workspace", type=Path)
    fallback.add_argument("--missing-receipt", required=True, action="append")
    fallback.add_argument("--candidate-receipt", required=True, action="append")

    return parser


def ReviewSuppliedResponse(
    path: Path, *, sessionWorkspace: Path | None = None, requestTemplate: str | None = None,
) -> dict[str, object]:
    """Interpret one explicitly selected pre-redacted response observation offline.

    Args:
        path: Operator-selected physical JSON file with only the selected profile's metadata.
        sessionWorkspace: Optional existing workspace holding an exact structural GET template.
        requestTemplate: Selected template digest; supply it together with its workspace.

    Returns:
        Safe posture result tied to the exact supplied bytes and identified as supplied input.

    Raises:
        ValueError: The profile, saved artifact, or exact input schema is invalid.
        OSError: The selected artifact cannot be read.
    """

    if sessionWorkspace is None and requestTemplate is None:
        review, _ = ReviewSelectedResponse(path)

        return review

    if sessionWorkspace is None or type(requestTemplate) is not str or (
        re.fullmatch(r"request:[0-9a-f]{64}", requestTemplate) is None
    ):
        raise ValueError("the session declaration requires a workspace and exact request reference")

    raw = ReadSelectedResponseBytes(path)
    review = ReviewResponseObservationBytes(raw)
    document = IntelligenceObject(BoundedJson(raw))

    if review["review"] not in ("session", "session-form"):
        raise ValueError("the session declaration requires a selected static session document")

    review["session_declaration"] = RecordedSessionDeclaration(
        document.get("document_url"), sessionWorkspace, requestTemplate,
    )

    return review


def RecordedSessionDeclaration(url: object, workspace: Path, reference: str) -> dict[str, object]:
    """Resolve a saved GET template's workspace-bound session declaration without execution.

    Args:
        url: The exact concrete document URL from the same observation bytes as the review.
        workspace: Explicit workspace selected by the operator.
        reference: Exact selected request-template digest.

    Returns:
        Digest references and revision identifying the declaration in the reopened model.
        Session execution and authentication remain unverified.

    Raises:
        ValueError: The document, model, template or session association does not match.
        OSError: The workspace or its model cannot be opened.
    """

    from fuzzy1337.model import LocalModelStore, ObjectKind
    from fuzzy1337.requests import Endpoint, RequestsFromObject

    if type(url) is not str or any(character in url for character in "?#{}"):
        raise ValueError("the session declaration requires a concrete GET document URL")

    parsed = urlsplit(url)
    state = LocalModelStore(workspace).Open()
    origin = f"{parsed.scheme}://{parsed.netloc}"
    identity = Endpoint(state.workspace_id, origin, parsed.path or "/").Identity()

    for item in state.Objects(ObjectKind.ENDPOINT):
        if item.identity != identity:
            continue

        for template in RequestsFromObject(item):
            if template.Reference() == reference and template.session_reference is not None:
                return {
                    "source": "stored-request-template", "model_revision": state.revision,
                    "endpoint_reference": item.Reference(), "request_reference": reference,
                    "session_reference": template.session_reference.Reference(),
                    "authentication": "unverified",
                }

    raise ValueError("no matching session declaration in the selected workspace model")


def ReadSelectedResponseBytes(path: Path) -> bytes:
    """Read one bounded, explicitly selected observation file using its physical-file guard.

    Args:
        path: Operator-selected physical JSON observation.

    Returns:
        The exact bytes used for review and provenance.
    """

    with BytesIO() as buffer:
        ReadArtifactFile(path.absolute(), "response-posture.json", buffer,
                         max_bytes=MAX_RESPONSE_REVIEW_BYTES)

        return buffer.getvalue()


def ReviewSelectedResponse(path: Path) -> tuple[dict[str, object], bool | None]:
    """Read one stable file and bind its cache designation to the same bytes as its review.

    Args:
        path: Explicit operator-selected physical observation file.

    Returns:
        The original review envelope and the optional cache sensitivity declaration.
    """

    return ReviewSelectedBytes(ReadSelectedResponseBytes(path))


def ReviewResponseObservationBytes(raw: bytes) -> dict[str, object]:
    """Interpret original pre-redacted observation bytes through a closed offline profile.

    Args:
        raw: One complete, bounded saved UTF-8 observation selected by the caller.

    Returns:
        A redacted posture result and exact byte digest with supplied-source attribution.

    Raises:
        ValueError: The observation exceeds the bounds or has unsupported data.
    """

    review, _ = ReviewSelectedBytes(raw)

    return review


def ReviewSelectedBytes(raw: bytes) -> tuple[dict[str, object], bool | None]:
    """Interpret selected bytes while preserving the original review envelope.

    Args:
        raw: Bounded saved observation bytes, including the original sensitivity declaration.

    Returns:
        A redacted, byte-identified review and the declared sensitivity for cache inputs.
    """

    if type(raw) is not bytes or len(raw) > MAX_RESPONSE_REVIEW_BYTES:
        raise ValueError("response posture requires bounded observation bytes")

    try:
        document = IntelligenceObject(BoundedJson(raw))

    except ValueError:
        # Decoder errors can retain the complete source or echo a supplied field name.
        document = None

    if document is None:
        raise ValueError("response posture requires a bounded UTF-8 JSON object")

    version = document.get("schema_version")

    if type(version) is not int or version != 1:
        raise ValueError("response posture requires schema version one")

    profile = document.get("profile")
    designation = None
    result: object

    if profile == "redirect":
        from fuzzy1337.web_redirect_posture import ViewSavedRedirectPosture

        fields = ReferenceFields(document, {
            "schema_version", "profile", "source_url", "status", "location_values",
        })
        sourceUrl, status = fields["source_url"], fields["status"]
        locations = IntelligenceArray(fields["location_values"], 64)

        if type(sourceUrl) is not str or type(status) is not int or any(
            type(value) is not str for value in locations
        ):
            raise ValueError("redirect metadata requires an exact source, status and locations")

        locationValues = cast(tuple[str, ...], tuple(locations))
        result = ViewSavedRedirectPosture(sourceUrl, status, locationValues)

    elif profile == "session":
        from fuzzy1337.web_session_posture import (
            AssessCredentialFormPosture,
            AssessSessionCookiePosture,
        )

        fields = ReferenceFields(document, {
            "schema_version", "profile", "document_url", "html", "cookie_facts",
        })
        url, html = fields["document_url"], fields["html"]
        cookies = IntelligenceArray(fields["cookie_facts"], 128)

        if url is None and html is None:
            forms = None

        elif type(url) is str and type(html) is str:
            forms = AssessCredentialFormPosture(url, html)

        else:
            raise ValueError("form posture requires a supplied URL and HTML together")

        result = {"cookie_posture": AssessSessionCookiePosture(cookies), "form_posture": forms}

    elif profile == "session-url":
        from fuzzy1337.web_session_posture import AssessSessionUrlPosture

        fields = ReferenceFields(document, {"schema_version", "profile", "url_facts"})
        result = AssessSessionUrlPosture(fields["url_facts"])

    elif profile == "session-form":
        from fuzzy1337.web_session_posture import AssessSessionFormPosture

        fields = ReferenceFields(document, {
            "schema_version", "profile", "document_url", "html", "form_contexts",
        })
        url, html = fields["document_url"], fields["html"]

        if type(url) is not str or type(html) is not str:
            raise ValueError("session form posture requires a supplied URL and static HTML")

        result = AssessSessionFormPosture(url, html, fields["form_contexts"])

    elif profile == "cache":
        from fuzzy1337.web_cache_posture import AssessSavedCachePosture

        fields = ReferenceFields(document, {
            "schema_version", "profile", "sensitive", "cache_control_values",
        })
        sensitive = fields["sensitive"]
        controls = IntelligenceArray(fields["cache_control_values"], 64)

        if type(sensitive) is not bool or any(type(value) is not str for value in controls):
            raise ValueError("cache posture requires explicit sensitivity and header values")

        designation = sensitive
        result = AssessSavedCachePosture(sensitive, cast(list[str], controls))

    else:
        raise ValueError("response posture requires a supported profile")

    return {"schema_version": 1, "state": "completed", "review": profile,
        "source_kind": "operator-supplied", "input_sha256": hashlib.sha256(raw).hexdigest(),
        "result": result}, designation


def CacheComparisonSide(
    review: dict[str, object], designation: bool | None,
) -> tuple[dict[str, object], bool]:
    """Summarize cache observations and their applicability to sensitive content.

    Args:
        review: Completed cache review from the selected original.
        designation: Sensitivity declared in the same original as the reviewed policy.

    Returns:
        Redacted cache facts and whether the sensitive-response checks apply.
    """

    from fuzzy1337.web_saved_scan import SummarizeCacheReview

    assessed, observations = SummarizeCacheReview(review["result"])
    applicable = assessed and designation is True

    return {"sensitive": designation, "status": "assessed" if assessed else "unknown",
            "observations": observations if applicable else None}, applicable


def CompareSuppliedResponsePosture(baseline: Path, candidate: Path) -> dict[str, object]:
    """Compare posture from two selected, pre-redacted observations offline.

    Args:
        baseline: Operator-selected baseline observation file.
        candidate: Operator-selected candidate using the same redirect, session or cache profile.

    Returns:
        Aggregate observed changes for comparable sections and explicit unknowns,
        bound to the exact bytes of both supplied observations.

    Raises:
        ValueError: Either observation is invalid or the selected profiles differ.
        OSError: Either observation cannot be read.
    """

    from fuzzy1337.web_posture_comparison import ComparePostureFacts, ComparePostureSection

    # Absolute spelling retains parent components and linked path names for the file guard.
    baseline, candidate = baseline.absolute(), candidate.absolute()
    baselineReview, baselineDesignation = ReviewSelectedResponse(baseline)

    # Keep case-distinct names separate on filesystems that support them.
    if str(baseline) == str(candidate):
        candidateReview, candidateDesignation = baselineReview, baselineDesignation

    else:
        candidateReview, candidateDesignation = ReviewSelectedResponse(candidate)

    profile = baselineReview["review"]

    if type(profile) is not str or profile not in {"redirect", "session", "cache"} or (
        profile != candidateReview["review"]
    ):
        raise ValueError("response comparison requires one shared saved posture profile")

    if profile == "cache":
        check = ComparePostureSection(CacheComparisonSide(baselineReview, baselineDesignation),
                                     CacheComparisonSide(candidateReview, candidateDesignation))
        result: dict[str, object] = {"outcome": check["outcome"], "checks": {"cache": check}}

    else:
        result = ComparePostureFacts(profile, IntelligenceObject(baselineReview["result"]),
            IntelligenceObject(candidateReview["result"]))

    return {"schema_version": 1, "state": "completed", "review": "posture-comparison",
        "source_kind": "operator-supplied", "profile": profile,
        "baseline_sha256": baselineReview["input_sha256"],
        "candidate_sha256": candidateReview["input_sha256"], "result": result}


def CheckOriginalHeaders(workspace_root: Path, scope_id: str, receipt_id: str, target_url: str,
                         owner_reference: str, policy_path: Path, analysis_reference: str,
                         approved: bool) -> tuple[dict[str, object], int]:
    """Pass fresh original revision bases to the existing offline SDK exactly once.

    Args:
        workspace_root: Explicit existing workspace, never a new capture destination.
        scope_id: Existing original source scope identity.
        receipt_id: Original acknowledged seven-role receipt manifest ID.
        target_url: Exact original URL spelling, checked before Target normalization.
        owner_reference: Explicit operator attribution, without an authentication claim.
        policy_path: Explicit current typed policy source, reread at each SDK boundary.
        analysis_reference: Explicit independent analysis identity.
        approved: Separate PASSIVE workflow opt-in, default denied by the parser.

    Returns:
        The unchanged SDK summary and its closed CLI exit classification.
    """

    from fuzzy1337.adapters.owned_response_capture import Destination
    from fuzzy1337.model import LocalModelStore
    from fuzzy1337.native_response_header_workflow import ApplyOwnedResponseHeaderCheck
    from fuzzy1337.scope import Target, TargetKind
    from fuzzy1337.workspace import LocalWorkspaceStore

    Destination(target_url)

    if not approved:
        raise PolicyDeniedError(PolicyDenialReason.CONFIRMATION_REQUIRED)

    workspace = LocalWorkspaceStore(workspace_root).Open()
    model = LocalModelStore(workspace_root).Open()

    def ReadHeaderPolicy() -> ImpactPolicy:
        """Refresh only the explicitly selected policy; approval supplies no permission."""

        return ReadNucleiPolicy(policy_path)

    summary = ApplyOwnedResponseHeaderCheck(workspace_root, scope_id, receipt_id,
        Target(TargetKind.URL, target_url), owner_reference, ReadHeaderPolicy,
        analysis_reference=analysis_reference, expected_model_revision=model.revision,
        expected_workspace_revision=workspace.revision, approve_passive_header_check=approved)
    status = 0 if summary.state in ("completed", "already-applied") else (
        3 if summary.state == "denied" else 4)

    return summary.ToDict(), status


def RunResponseCommands(argv: Sequence[str], output: TextIO, *, json_output: bool = False) -> int:
    """Dispatch shared CLI/shell capture, offline reviews and historical replay.

    Args:
        argv: Exact explicit namespace arguments, excluding global --json.
        output: Existing presentation stream, never a raw evidence destination.
        json_output: Emit the one safe schema-versioned result as JSON.

    Returns:
        Zero for completed/already-applied interpretation or acknowledged capture/verified replay,
        two for invalid inputs, three for denial, four for failed/partial custody or persistence,
        or 130 for capture cancellation.
    """

    parser = ResponseParser()
    args = parser.parse_args(argv)

    if args.action == "capture" and (args.events_json and json_output or args.plan and (
        args.events_json or args.approve_safe_response_capture
    )):
        parser.error("choose read-only plan, one JSON summary or one structured event stream")

    try:
        if args.action in ("replay", "replay-headers"):
            try:
                if args.action == "replay-headers":
                    from fuzzy1337.native_response_header_workflow import (
                        ReplayOwnedResponseHeaderCheck,
                    )

                    document = ReplayOwnedResponseHeaderCheck(args.workspace,
                        args.assessment).ToDict()

                else:
                    document = ReplayOwnedResponse(args.workspace, args.receipt).ToDict()

            except ValueError:
                WriteJson(output, {"schema_version": 1, "state": "failed", "failure": {
                    "code": "integrity", "message": "Original response association is unknown"}})

                return 4

            status = 0

        elif args.action == "check-headers":
            document, status = CheckOriginalHeaders(args.workspace, args.scope, args.receipt,
                args.target, args.owner, args.policy, args.analysis_reference,
                args.approve_passive_header_check)

        elif args.action == "review-posture":
            WriteJson(output, ReviewSuppliedResponse(
                args.observation, sessionWorkspace=args.session_workspace,
                requestTemplate=args.request_template,
            ))

            return 0

        elif args.action == "compare-posture":
            outputPaths = args.output_html or ()

            if len(outputPaths) > 1:
                raise ValueError("select at most one comparison HTML destination")

            comparison = CompareSuppliedResponsePosture(args.baseline, args.candidate)

            if outputPaths:
                from fuzzy1337.report_commands import PublishReport, ReportFailure, ReportOutputPath
                from fuzzy1337.web_saved_comparison_html import RenderSavedWebComparisonHtml

                try:
                    destination = ReportOutputPath(outputPaths[0])
                    PublishReport(destination, RenderSavedWebComparisonHtml(comparison))

                except ReportFailure as error:
                    code = "invalid_configuration" if error.status == 2 else error.kind
                    WriteJson(output, {"schema_version": 1, "state": "failed",
                        "failure": {"code": code, "message": "Comparison HTML could not complete"},
                        "output_published": error.published})

                    return error.status

            WriteJson(output, comparison)

            return 0

        elif args.action == "scan-saved":
            from fuzzy1337.demo_saved_web import RunSavedWebScanCommand

            return RunSavedWebScanCommand(args.output_root, output,
                observations=tuple(args.observations))

        elif args.action == "review-fallback":
            from fuzzy1337.web_response_calibration import ViewRetainedResponseFallback

            if len(args.missing_receipt) != 2 or len(args.candidate_receipt) != 1:
                parser.error("Select exactly two missing-page receipts and one candidate receipt.")

            first, second = args.missing_receipt
            candidate, = args.candidate_receipt
            receipts = (first, second, candidate)

            if len(set(receipts)) != len(receipts) or any(
                not item.startswith("sha256:") for item in receipts
            ):
                raise ValueError("fallback review requires three different receipt IDs")

            for item in receipts:
                RequireEvidenceDigest(item[7:])

            try:
                result = ViewRetainedResponseFallback(args.workspace, first, second, candidate)

            except ValueError:
                WriteJson(output, {"schema_version": 1, "state": "failed", "failure": {
                    "code": "integrity", "message": "Selected response originals are unverified"}})

                return 4

            WriteJson(output, {"schema_version": 1, "state": "completed",
                "review": "retained-fallback", "source_kind": "verified-originals",
                "result": result})

            return 0

        else:
            def ReadPolicy() -> ImpactPolicy:
                """Read selected current policy without deriving permission from approval."""

                return ReadNucleiPolicy(args.policy)

            if args.plan:
                document = PlanOwnedResponseCapture(args.workspace, args.scope, args.target,
                    args.owner, ReadPolicy).ToDict()
                WriteJson(output, document)

                return 0

            def OnEvent(event: JobEvent) -> None:
                """Stream only original safe job events, without executor response fragments."""

                if args.events_json:
                    WriteJson(output, {"schema_version": 1, "type": "event",
                                       "event": json.loads(SerializeContract(event))})

            summary = asyncio.run(RunOwnedResponseCapture(args.workspace, args.scope, args.target,
                args.owner, ReadPolicy,
                approve_safe_response_capture=args.approve_safe_response_capture, on_event=OnEvent))
            document = summary.ToDict()
            status = summary.ExitCode()

            if args.events_json:
                WriteJson(output, {"schema_version": 1, "type": "summary", "summary": document})

                return status

        if json_output:
            WriteJson(output, document)

        else:
            output.write(f"Response {args.action}: {document['state']}; "
                         f"model revision {document['model_revision']}; "
                         f"workspace revision {document['workspace_revision']}\n")
            output.flush()

        return status

    except (OwnedResponseAuthorityDeniedError, PolicyDeniedError):
        code, status = "authorization", 3

    except (EvidenceError, OSError, WorkspaceBusyError, WorkspaceConflictError):
        code, status = "storage", 4

    except ValueError:
        code, status = "invalid_configuration", 2

    WriteJson(output, {"schema_version": 1, "state": "failed",
        "failure": {"code": code, "message": "Owned response command could not complete"}})

    return status
