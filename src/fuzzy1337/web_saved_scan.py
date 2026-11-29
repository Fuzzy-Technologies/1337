# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Aggregate offline reviews of operator-supplied web response observations."""

from __future__ import annotations

import re
from typing import cast

from fuzzy1337.web_posture_comparison import (
    RequirePostureFields,
    SummarizeCookiePosture,
    SummarizeFormPosture,
    SummarizeRedirectPosture,
)

__all__ = ["BuildSavedWebScan"]

MAX_SAVED_WEB_SCAN_INPUTS = 16
_INVALID_REVIEWS = "saved web scan requires valid reviews with distinct input digests"
_DIGEST = re.compile(r"[0-9a-f]{64}")
_REVIEW_FIELDS = {"schema_version", "state", "review", "source_kind", "input_sha256", "result"}
_PROFILES = ("redirect", "session", "cache")
_REDIRECT_OBSERVATIONS = {
    "https_downgrade": "https-downgrade",
    "cross_origin": "cross-origin-redirect",
    "absent": "missing-redirect-location",
}
_CACHE_OBSERVATIONS = ("sensitive-cache-missing-no-store", "sensitive-cache-explicit-shared")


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

    return status == "assessed", counts


def SummarizeScanReview(profile: str, value: object) -> tuple[bool, dict[str, int]]:
    """Reduce a completed review of a supported profile to status and fixed counts.

    Args:
        profile: Validated redirect, session or cache review type.
        value: The profile-specific result from the review.

    Returns:
        Whether all supplied sections were assessed and the positive observation counts.

    Raises:
        ValueError: The result violates the selected profile contract.
    """

    if profile == "redirect":
        redirect, assessed = SummarizeRedirectPosture(value)
        code = _REDIRECT_OBSERVATIONS.get(cast(str, redirect["classification"]))

        return assessed, {code: 1} if code is not None else {}

    if profile == "cache":
        return SummarizeCacheReview(value)

    result = RequirePostureFields(value, {"cookie_posture", "form_posture"})
    cookies, cookiesAssessed = SummarizeCookiePosture(result["cookie_posture"])
    forms, formsAssessed = SummarizeFormPosture(result["form_posture"])
    observations = cast(dict[str, int], cookies["observation_counts"])

    if forms is not None:
        observations = observations | cast(dict[str, int], forms["observation_counts"])

    return cookiesAssessed and (forms is None or formsAssessed), {
        code: count for code, count in observations.items() if count > 0
    }


def BuildSavedWebScan(reviews: tuple[dict[str, object], ...]) -> dict[str, object]:
    """Report bounded saved web response posture using only the completed reviews.

    Args:
        reviews: One to sixteen review dictionaries in operator input order. Each is
            from a redirect, session or cache review of distinct operator-supplied bytes.

    Returns:
        One status and positive observation counts per input, with position and digest
        for traceability. Batch counts total assessed inputs, unknown inputs and all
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
            ) or (type(source) is not str or source != "operator-supplied") or (
                type(profile) is not str or profile not in _PROFILES
            ) or (
                type(digest) is not str or _DIGEST.fullmatch(digest) is None or digest in digests
            ):
                raise ValueError(_INVALID_REVIEWS)

            assessed, observations = SummarizeScanReview(profile, review["result"])

        except ValueError:
            raise ValueError(_INVALID_REVIEWS) from None

        status = "assessed" if assessed else "unknown"
        digests.add(digest)
        counts[status] += 1
        counts["observations"] += sum(observations.values())
        inputs.append({
            "position": position, "profile": profile, "input_sha256": digest,
            "status": status, "observations": observations,
        })

    return {
        "schema_version": 1, "profile": "saved-http-posture.v1", "source_kind": "operator-supplied",
        "inputs": inputs, "counts": counts,
    }
