# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Review and compare saved response observations in local files."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from io import BytesIO
from pathlib import Path
from typing import TextIO, cast

from fuzzy1337.artifact_inputs import ReadArtifactFile
from fuzzy1337.evidence import EvidenceError
from fuzzy1337.intel_references import ReferenceFields
from fuzzy1337.intelligence import BoundedJson, IntelligenceArray, IntelligenceObject
from fuzzy1337.workspace_commands import ProductArgumentParser, WriteJson

MAX_RESPONSE_REVIEW_BYTES = 512 * 1024


def ResponseParser() -> ProductArgumentParser:
    """Select a bounded, local saved-observation review or comparison.

    Returns:
        Finite response namespace parser preserving all other existing command contracts.
    """

    parser = ProductArgumentParser(prog="1337 response")
    actions = parser.add_subparsers(dest="action", required=True)
    posture = actions.add_parser("review-posture", help="Review one saved response observation.")
    posture.add_argument("observation", type=Path)
    comparison = actions.add_parser("compare-posture",
        help="Compare posture across two saved response observations.")
    comparison.add_argument("baseline", type=Path)
    comparison.add_argument("candidate", type=Path)
    comparison.add_argument("--output-html", type=Path,
        help="Publish a standalone comparison to a new file.")
    return parser


def ReviewSuppliedResponse(path: Path) -> dict[str, object]:
    """Interpret one explicitly selected pre-redacted response observation offline.

    Args:
        path: Operator-selected physical JSON file with only the selected profile's metadata.

    Returns:
        Safe posture result tied to the exact supplied bytes and identified as supplied input.

    Raises:
        ValueError: The profile, saved artifact, or exact input schema is invalid.
        OSError: The selected artifact cannot be read.
    """

    review, _ = ReviewSelectedResponse(path)

    return review


def ReviewSelectedResponse(path: Path) -> tuple[dict[str, object], bool | None]:
    """Read one stable file and bind its cache designation to the same bytes as its review.

    Args:
        path: Explicit operator-selected physical observation file.

    Returns:
        The original review envelope and the optional cache sensitivity declaration.
    """

    with BytesIO() as buffer:
        ReadArtifactFile(path.absolute(), "response-posture.json", buffer,
                         max_bytes=MAX_RESPONSE_REVIEW_BYTES)

        return ReviewSelectedBytes(buffer.getvalue())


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

    document = IntelligenceObject(BoundedJson(raw))

    version = document.get("schema_version")

    if type(version) is not int or version != 1:
        raise ValueError("response posture requires schema version one")

    profile = document.get("profile")
    designation = None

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

    baselineReview, baselineDesignation = ReviewSelectedResponse(baseline)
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


def RunResponseCommands(argv: Sequence[str], output: TextIO, *, json_output: bool = False) -> int:
    """Write a redacted review or comparison of saved observations.

    Args:
        argv: Local input selections and optional HTML destination.
        output: Caller-owned output stream.
        json_output: Accepted for compatibility with the JSON presentation.

    Returns:
        Zero for success, two for invalid input or four for a storage failure.
    """

    parser = ResponseParser()
    args = parser.parse_args(argv)

    try:
        if args.action == "review-posture":
            WriteJson(output, ReviewSuppliedResponse(args.observation))

            return 0

        comparison = CompareSuppliedResponsePosture(args.baseline, args.candidate)

        if args.output_html is not None:
            from fuzzy1337.report_commands import PublishReport, ReportFailure, ReportOutputPath
            from fuzzy1337.web_saved_comparison_html import RenderSavedWebComparisonHtml

            try:
                destination = ReportOutputPath(args.output_html)
                PublishReport(destination, RenderSavedWebComparisonHtml(comparison))

            except ReportFailure as error:
                code = "invalid_configuration" if error.status == 2 else error.kind
                WriteJson(output, {"schema_version": 1, "state": "failed",
                    "failure": {"code": code, "message": "Comparison HTML could not complete"},
                    "output_published": error.published})

                return error.status

        WriteJson(output, comparison)

        return 0

    except (EvidenceError, OSError):
        code, status = "storage", 4

    except ValueError:
        code, status = "invalid_configuration", 2

    WriteJson(output, {"schema_version": 1, "state": "failed",
        "failure": {"code": code, "message": "Saved response review could not complete"}})

    return status
