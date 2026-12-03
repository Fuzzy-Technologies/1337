# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Compare redacted response posture summaries without inferring row identities."""

from __future__ import annotations

from typing import Literal, TypedDict

from fuzzy1337.captured_web import MAX_MARKUP_TOKENS

__all__ = ["ComparePostureFacts"]

_INVALID_FACTS = "response posture comparison received unsupported facts"
_REDIRECT_COUNT_BOUNDS = {
    "not_redirect": (0, 64),
    "absent": (0, 0),
    "ambiguous": (2, 64),
    "same_origin": (1, 1),
    "cross_origin": (1, 1),
    "https_downgrade": (1, 1),
    "malformed_or_unsupported": (1, 1),
}
_ROW_STATUSES = ("assessed", "expired", "unknown")
MAX_POSTURE_COOKIE_ROWS = 128
COOKIE_OBSERVATION_CODES = (
    "missing-secure", "missing-http-only", "missing-explicit-same-site", "invalid-same-site",
    "same-site-none-without-secure",
)
FORM_OBSERVATION_CODES = ("http-document", "http-submit", "password-in-get", "cross-origin-submit")

type PostureOutcome = Literal["changed", "unchanged", "unassessed"]


class PostureCheck(TypedDict):
    """Aggregate section comparison with independent summaries for the two snapshots."""

    outcome: PostureOutcome
    baseline: dict[str, object] | None
    candidate: dict[str, object] | None


def RequirePostureFields(value: object, fields: set[str]) -> dict[str, object]:
    """Require the fixed fields of one generated posture record.

    Args:
        value: Record from a completed observation review.
        fields: Exact field names of the expected record.

    Returns:
        The checked record.

    Raises:
        ValueError: The record type or fields are unsupported.
    """

    if type(value) is not dict or value.keys() != fields:
        raise ValueError(_INVALID_FACTS)

    return value


def SummarizeRedirectPosture(value: object) -> tuple[dict[str, object], bool]:
    """Summarize redirect classification and occurrence count with assessment coverage.

    Args:
        value: Nested redirect result from a completed observation review.

    Returns:
        Redacted redirect facts and whether they support comparison.

    Raises:
        ValueError: The redirect facts are outside the supported result contract.
    """

    result = RequirePostureFields(value, {"classification", "location_count"})
    classification, count = result["classification"], result["location_count"]

    if type(classification) is not str or classification not in _REDIRECT_COUNT_BOUNDS:
        raise ValueError(_INVALID_FACTS)

    minimum, maximum = _REDIRECT_COUNT_BOUNDS[classification]

    if type(count) is not int or not minimum <= count <= maximum:
        raise ValueError(_INVALID_FACTS)

    return {"classification": classification, "location_count": count}, classification not in {
        "ambiguous", "malformed_or_unsupported",
    }


def CountPostureRows(
    value: object, codes: tuple[str, ...], limit: int, cookieRows: bool,
) -> tuple[dict[str, int], dict[str, int]]:
    """Count exact statuses and supported observations without retaining row positions.

    Args:
        value: Generated posture rows.
        codes: Fixed observation codes for the selected kind of row.
        limit: Maximum supported count and source position.
        cookieRows: Whether rows may be expired or unrelated cookie records.

    Returns:
        Status counts and observation counts, including zero counts.

    Raises:
        ValueError: A row or its observations are outside the supported result contract.
    """

    if type(value) is not list or len(value) > limit:
        raise ValueError(_INVALID_FACTS)

    statuses = dict.fromkeys(_ROW_STATUSES, 0)
    observations = dict.fromkeys(codes, 0)
    positions: set[int] = set()

    if cookieRows:
        statuses["unrelated"] = 0

    for item in value:
        row = RequirePostureFields(item, {"position", "status", "observations"})
        position, status, found = row["position"], row["status"], row["observations"]

        if type(position) is not int or not 1 <= position <= limit or position in positions or (
            type(status) is not str or status not in statuses
        ) or (
            type(found) is not list or len(found) > len(codes)
        ) or (status in ("expired", "unrelated") and (not cookieRows or found)):
            raise ValueError(_INVALID_FACTS)

        positions.add(position)
        statuses[status] += 1
        seen: set[str] = set()

        for code in found:
            if type(code) is not str or code not in observations or code in seen:
                raise ValueError(_INVALID_FACTS)

            seen.add(code)
            observations[code] += 1

        if cookieRows:
            alternatives = seen.intersection({"missing-explicit-same-site", "invalid-same-site"})
            noneWithoutSecure = "same-site-none-without-secure" in seen

            if len(alternatives) > 1 or (
                noneWithoutSecure and ("missing-secure" not in seen or alternatives)
            ):
                raise ValueError(_INVALID_FACTS)

            allAttributesKnown = {"missing-secure", "missing-http-only"} <= seen and (
                bool(alternatives) or noneWithoutSecure
            )

            if status == "unknown" and allAttributesKnown:
                raise ValueError(_INVALID_FACTS)

        elif status == "unknown":
            # The document scheme is resolved independently of form submission.
            if seen.difference({"http-document"}):
                raise ValueError(_INVALID_FACTS)

        elif "cross-origin-submit" not in seen and (
            ("http-document" in seen) != ("http-submit" in seen)
        ):
            raise ValueError(_INVALID_FACTS)

    return statuses, observations


def SummarizeCookiePosture(value: object) -> tuple[dict[str, object], bool]:
    """Summarize selected cookie facts with explicit unknown and expired counts.

    Args:
        value: Generated cookie posture result from one observation.

    Returns:
        Cookie counts and whether the supplied cookie set is completely assessed.
    """

    result = RequirePostureFields(value, {"cookies"})
    statuses, observations = CountPostureRows(
        result["cookies"], COOKIE_OBSERVATION_CODES, MAX_POSTURE_COOKIE_ROWS, True,
    )

    return {"status_counts": statuses, "observation_counts": observations}, statuses["unknown"] == 0


def SummarizeFormPosture(value: object) -> tuple[dict[str, object] | None, bool]:
    """Summarize document status and form rows, distinguishing absent HTML from empty rows.

    Args:
        value: Generated form posture result, or None for a cookie-only observation.

    Returns:
        Form counts when supplied and whether supported HTML permits comparison.

    Raises:
        ValueError: The document status or form facts are unsupported.
    """

    if value is None:
        return None, False

    result = RequirePostureFields(value, {"status", "forms"})
    status = result["status"]

    if type(status) is not str or status not in ("assessed", "unknown"):
        raise ValueError(_INVALID_FACTS)

    statuses, observations = CountPostureRows(
        result["forms"], FORM_OBSERVATION_CODES, MAX_MARKUP_TOKENS, False,
    )

    formCount = statuses["assessed"] + statuses["unknown"]

    if (status == "assessed" and statuses["unknown"]) or (
        observations["http-document"] not in (0, formCount)
    ):
        raise ValueError(_INVALID_FACTS)

    return {"status": status, "status_counts": statuses, "observation_counts": observations}, (
        status == "assessed"
    )


def ComparePostureSection(
    baseline: tuple[dict[str, object] | None, bool],
    candidate: tuple[dict[str, object] | None, bool],
) -> PostureCheck:
    """Compare section summaries only when both have complete assessment coverage.

    Args:
        baseline: Baseline summary and whether its coverage supports comparison.
        candidate: Candidate summary and whether its coverage supports comparison.

    Returns:
        Both summaries and one supported comparison outcome.
    """

    baselineSummary, baselineComplete = baseline
    candidateSummary, candidateComplete = candidate
    outcome: PostureOutcome = "unassessed"

    if baselineComplete and candidateComplete:
        outcome = "unchanged" if baselineSummary == candidateSummary else "changed"

    return {"outcome": outcome, "baseline": baselineSummary, "candidate": candidateSummary}


def ComparePostureFacts(
    profile: str, baseline: dict[str, object], candidate: dict[str, object],
) -> dict[str, object]:
    """Compare supported summaries derived from two explicitly selected saved observations.

    Args:
        profile: Common completed review profile, either redirect or session.
        baseline: Nested result from the supplied response review of the baseline.
        candidate: Nested result from the supplied response review of the candidate.

    Returns:
        Per-section aggregate counts and outcomes. Any comparable change establishes
        a changed overall outcome. Without one, incomplete coverage yields unassessed.
        Only supplied sections are included, with no positions or source identifiers.

    Raises:
        ValueError: The profile or either reviewed result has an unsupported shape or value.
    """

    checks: dict[str, PostureCheck] = {}

    if profile == "redirect":
        checks["redirect"] = ComparePostureSection(
            SummarizeRedirectPosture(baseline), SummarizeRedirectPosture(candidate),
        )

    elif profile == "session":
        baseline = RequirePostureFields(baseline, {"cookie_posture", "form_posture"})
        candidate = RequirePostureFields(candidate, {"cookie_posture", "form_posture"})
        checks["cookies"] = ComparePostureSection(
            SummarizeCookiePosture(baseline["cookie_posture"]),
            SummarizeCookiePosture(candidate["cookie_posture"]),
        )
        baselineForms = baseline["form_posture"]
        candidateForms = candidate["form_posture"]

        if baselineForms is not None or candidateForms is not None:
            checks["forms"] = ComparePostureSection(
                SummarizeFormPosture(baselineForms), SummarizeFormPosture(candidateForms),
            )

    else:
        raise ValueError(_INVALID_FACTS)

    outcomes = {check["outcome"] for check in checks.values()}
    outcome: PostureOutcome = "unchanged"

    if "changed" in outcomes:
        outcome = "changed"

    elif "unassessed" in outcomes:
        outcome = "unassessed"

    return {"outcome": outcome, "checks": checks}
