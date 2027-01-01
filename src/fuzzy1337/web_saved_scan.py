# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Aggregate offline reviews of operator-supplied web response observations."""

from __future__ import annotations

import re
from typing import cast

from fuzzy1337.captured_web import MAX_MARKUP_TOKENS
from fuzzy1337.web_posture_comparison import (
    COOKIE_OBSERVATION_CODES,
    FORM_OBSERVATION_CODES,
    MAX_POSTURE_COOKIE_ROWS,
    RequirePostureFields,
    SummarizeCookiePosture,
    SummarizeFormPosture,
    SummarizeRedirectPosture,
)
from fuzzy1337.web_session_posture import MAX_SESSION_ROWS

__all__ = ["BuildSavedWebScan"]

MAX_SAVED_WEB_SCAN_INPUTS = 16
_INVALID_REVIEWS = "saved web scan requires valid reviews with distinct input digests"
_INVALID_SCAN = "saved web scan requires a complete redacted result"
_DIGEST = re.compile(r"[0-9a-f]{64}")
_REVIEW_FIELDS = {"schema_version", "state", "review", "source_kind", "input_sha256", "result"}
_SCAN_FIELDS = {"schema_version", "profile", "source_kind", "inputs", "counts"}
_INPUT_FIELDS = {"position", "profile", "input_sha256", "status", "observations"}
_SCAN_PROFILE = "saved-http-posture.v1"
_SOURCE_KIND = "operator-supplied"
_PROFILES = ("redirect", "session", "cache", "session-form", "session-url")
_REDIRECT_OBSERVATIONS = {
    "https_downgrade": "https-downgrade",
    "cross_origin": "cross-origin-redirect",
    "absent": "missing-redirect-location",
}
_CACHE_MISSING_NO_STORE = "sensitive-cache-missing-no-store"
_CACHE_OBSERVATIONS = (_CACHE_MISSING_NO_STORE, "sensitive-cache-explicit-shared")
_CACHE_OBSERVATION_SETS: tuple[frozenset[str], frozenset[str], frozenset[str]] = (
    frozenset(), frozenset({_CACHE_MISSING_NO_STORE}), frozenset(_CACHE_OBSERVATIONS),
)
_OCCURRENCE_LIMITS = {
    "redirect": dict.fromkeys(_REDIRECT_OBSERVATIONS.values(), 1),
    "session": {
        **dict.fromkeys(COOKIE_OBSERVATION_CODES, MAX_POSTURE_COOKIE_ROWS),
        **dict.fromkeys(FORM_OBSERVATION_CODES, MAX_MARKUP_TOKENS),
    },
    "cache": dict.fromkeys(_CACHE_OBSERVATIONS, 1),
    "session-form": {"no-recognized-hidden-token-field": MAX_SESSION_ROWS},
    "session-url": dict.fromkeys(
        ("session-parameter-in-query", "session-parameter-in-path"), MAX_SESSION_ROWS,
    ),
}


def ValidateSavedWebScan(scan: object) -> dict[str, object]:
    """Copy the exact redacted batch schema and recheck all source and count invariants.

    Args:
        scan: Current or historical schema-one result from the saved-posture reducer.

    Returns:
        A detached snapshot with bounded input rows, supported codes and derived counts.
        An unknown row can retain independently observed posture facts.

    Raises:
        ValueError: The supplied result contains unsupported or inconsistent data.
    """

    def Fields(value: object, fields: set[str]) -> dict[str, object]:
        """Copy an exact bounded record before validating its field values."""

        if type(value) is not dict or len(value) != len(fields):
            raise ValueError(_INVALID_SCAN)

        snapshot = value.copy()

        if len(snapshot) != len(fields) or any(
            type(key) is not str or key not in fields for key in snapshot
        ):
            raise ValueError(_INVALID_SCAN)

        return snapshot

    document = Fields(scan, _SCAN_FIELDS)
    version = document["schema_version"]
    profile = document["profile"]
    source = document["source_kind"]
    sourceRows = document["inputs"]

    if type(version) is not int or version != 1 or (
        type(profile) is not str or profile != _SCAN_PROFILE
    ) or (type(source) is not str or source != _SOURCE_KIND) or type(sourceRows) is not list:
        raise ValueError(_INVALID_SCAN)

    inputs = sourceRows[:MAX_SAVED_WEB_SCAN_INPUTS + 1]

    if not 1 <= len(inputs) <= MAX_SAVED_WEB_SCAN_INPUTS:
        raise ValueError(_INVALID_SCAN)

    rows = []
    digests: set[str] = set()
    counts = {"assessed": 0, "unknown": 0, "observations": 0}

    for position, item in enumerate(inputs, start=1):
        row = Fields(item, _INPUT_FIELDS)
        inputPosition, inputProfile, status = row["position"], row["profile"], row["status"]
        digest, observations = row["input_sha256"], row["observations"]

        if type(inputPosition) is not int or position != inputPosition or (
            type(inputProfile) is not str or inputProfile not in _OCCURRENCE_LIMITS
        ) or (
            type(status) is not str or status not in ("assessed", "unknown", "not-applicable")
        ) or (
            type(digest) is not str or _DIGEST.fullmatch(digest) is None or digest in digests
        ) or type(observations) is not dict:
            raise ValueError(_INVALID_SCAN)

        limits = _OCCURRENCE_LIMITS[inputProfile]
        maximumCodes = 1 if inputProfile == "redirect" else len(limits)
        validated: dict[str, int] = {}

        if status == "not-applicable" and (inputProfile not in {
            "session", "session-form", "session-url",
        } or observations):
            raise ValueError(_INVALID_SCAN)

        if len(observations) > maximumCodes:
            raise ValueError(_INVALID_SCAN)

        for code, count in observations.copy().items():
            if len(validated) >= maximumCodes or type(code) is not str or code not in limits or (
                type(count) is not int or not 1 <= count <= limits[code]
            ):
                raise ValueError(_INVALID_SCAN)

            validated[code] = count

        # Older reduced reports may retain an observation alongside an unknown status.
        if inputProfile == "cache" and validated.keys() not in _CACHE_OBSERVATION_SETS:
            raise ValueError(_INVALID_SCAN)

        rows.append({"position": position, "profile": inputProfile, "input_sha256": digest,
                     "status": status, "observations": validated})
        digests.add(digest)
        counts[status] = counts.get(status, 0) + 1
        counts["observations"] += sum(validated.values())

    claimedCounts = Fields(document["counts"], set(counts))

    if any(type(claimedCounts[key]) is not int or claimedCounts[key] != count
           for key, count in counts.items()):
        raise ValueError(_INVALID_SCAN)

    return {"schema_version": version, "profile": profile, "source_kind": source,
            "inputs": rows, "counts": counts}


def SummarizeCacheReview(value: object) -> tuple[bool, dict[str, int]]:
    """Validate one cache result and count each supported observation once.

    Args:
        value: Generated cache result with assessment status and observation codes.

    Returns:
        Whether the input was assessed and the fixed positive observation counts.

    Raises:
        ValueError: The result contains unsupported fields, status or observation codes.
    """

    result = RequirePostureFields(value, {"status", "observations"})
    status, observations = result["status"], result["observations"]

    if type(status) is not str or status not in ("assessed", "unknown") or (
        type(observations) is not list or len(observations) > len(_CACHE_OBSERVATIONS)
    ):
        raise ValueError(_INVALID_REVIEWS)

    counts: dict[str, int] = {}

    for code in observations:
        if type(code) is not str or code not in _CACHE_OBSERVATIONS or code in counts:
            raise ValueError(_INVALID_REVIEWS)

        counts[code] = 1

    if (status == "unknown" and counts) or counts.keys() not in _CACHE_OBSERVATION_SETS:
        raise ValueError(_INVALID_REVIEWS)

    return status == "assessed", counts


def SummarizeSessionRows(profile: str, value: object) -> tuple[str, dict[str, int]]:
    """Count bounded source-position observations for session URL and form reviews.

    Args:
        profile: The selected session-url or session-form profile.
        value: Generated redacted result of the corresponding offline review.

    Returns:
        Assessment status and counts of observed posture conditions.

    Raises:
        ValueError: The result cannot be produced by the selected profile.
    """

    formReview = profile == "session-form"
    result = RequirePostureFields(value, {"status", "forms"} if formReview else {"urls"})
    rows = result["forms" if formReview else "urls"]

    if type(rows) is not list or len(rows) > MAX_SESSION_ROWS or (not formReview and not rows):
        raise ValueError(_INVALID_REVIEWS)

    counts: dict[str, int] = {}
    complete = True
    eligible = False
    allowed = _OCCURRENCE_LIMITS[profile]

    for index, value in enumerate(rows, 1):
        row = RequirePostureFields(value, {"position", "status", "observations"})
        status, found = row["status"], row["observations"]

        if type(row["position"]) is not int or row["position"] != index or (
            type(status) is not str or status not in {"assessed", "expired", "unknown", "unrelated"}
        ) or type(found) is not list or len(found) > len(allowed) or any(
            type(code) is not str or code not in allowed for code in found
        ) or len(set(found)) != len(found):
            raise ValueError(_INVALID_REVIEWS)

        if (status in {"expired", "unrelated"} and found) or (
            status == "unknown" and (len(found) > 1 or (formReview and found))
        ):
            raise ValueError(_INVALID_REVIEWS)

        complete &= status != "unknown"
        eligible |= status == "assessed"

        for code in found:
            counts[code] = counts.get(code, 0) + 1

    outcome = "unknown"

    if complete:
        outcome = "assessed" if eligible else "not-applicable"

    if formReview:
        status = result["status"]

        if status == "unknown" and not rows:
            outcome = "unknown"

        if type(status) is not str or status != outcome:
            raise ValueError(_INVALID_REVIEWS)

    return outcome, counts


def SummarizeScanReview(profile: str, value: object) -> tuple[str, dict[str, int]]:
    """Reduce a completed review of a supported profile to status and fixed counts.

    Args:
        profile: Validated saved observation profile.
        value: The profile-specific result from the review.

    Returns:
        Assessment status and positive observation counts for the supplied sections.

    Raises:
        ValueError: The result violates the selected profile contract.
    """

    if profile in ("session-form", "session-url"):
        return SummarizeSessionRows(profile, value)

    if profile == "redirect":
        redirect, assessed = SummarizeRedirectPosture(value)
        code = _REDIRECT_OBSERVATIONS.get(cast(str, redirect["classification"]))

        return "assessed" if assessed else "unknown", {code: 1} if code is not None else {}

    if profile == "cache":
        assessed, counts = SummarizeCacheReview(value)

        return "assessed" if assessed else "unknown", counts

    result = RequirePostureFields(value, {"cookie_posture", "form_posture"})
    cookies, cookiesAssessed = SummarizeCookiePosture(result["cookie_posture"])
    forms, formsAssessed = SummarizeFormPosture(result["form_posture"])
    observations = cast(dict[str, int], cookies["observation_counts"])

    if forms is not None:
        observations = observations | cast(dict[str, int], forms["observation_counts"])

    status = "unknown"

    if cookiesAssessed and (forms is None or formsAssessed):
        cookieStatuses = cast(dict[str, int], cookies["status_counts"])
        formStatuses = cast(dict[str, int], forms["status_counts"]) if forms is not None else {}
        eligible = cookieStatuses["assessed"] + formStatuses.get("assessed", 0)
        status = "assessed" if eligible else "not-applicable"

    return status, {
        code: count for code, count in observations.items() if count > 0
    }


def BuildSavedWebScan(reviews: tuple[dict[str, object], ...]) -> dict[str, object]:
    """Report bounded saved web response posture using only the completed reviews.

    Args:
        reviews: One to sixteen review dictionaries in operator input order. Each is
            from a supported saved posture profile and distinct operator-supplied bytes.

    Returns:
        One status and positive observation counts per input, with position and digest
        for traceability. Batch counts total assessed, unknown and inapplicable inputs and all
        observation occurrences. Unknown inputs retain independent observations.

    Raises:
        ValueError: The batch size, review shape or contents are unsupported, or input
            digests repeat. The diagnostic does not include any supplied values.
    """

    if type(reviews) is not tuple or not 1 <= len(reviews) <= MAX_SAVED_WEB_SCAN_INPUTS:
        raise ValueError(_INVALID_REVIEWS)

    inputs: list[dict[str, object]] = []
    digests: set[str] = set()
    counts = {"assessed": 0, "unknown": 0, "observations": 0}

    for position, reviewed in enumerate(reviews, start=1):
        try:
            review = RequirePostureFields(reviewed, _REVIEW_FIELDS)
            version = review["schema_version"]
            state, source = review["state"], review["source_kind"]
            profile, digest = review["review"], review["input_sha256"]

            if (type(version) is not int or version != 1) or (
                type(state) is not str or state != "completed"
            ) or (type(source) is not str or source != _SOURCE_KIND) or (
                type(profile) is not str or profile not in _PROFILES
            ) or (
                type(digest) is not str or _DIGEST.fullmatch(digest) is None or digest in digests
            ):
                raise ValueError(_INVALID_REVIEWS)

            status, observations = SummarizeScanReview(profile, review["result"])

        except ValueError:
            raise ValueError(_INVALID_REVIEWS) from None

        digests.add(digest)
        counts[status] = counts.get(status, 0) + 1
        counts["observations"] += sum(observations.values())
        inputs.append({
            "position": position, "profile": profile, "input_sha256": digest,
            "status": status, "observations": observations,
        })

    return {
        "schema_version": 1, "profile": _SCAN_PROFILE, "source_kind": _SOURCE_KIND,
        "inputs": inputs, "counts": counts,
    }
