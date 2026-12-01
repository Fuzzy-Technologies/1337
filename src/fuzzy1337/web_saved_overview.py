# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Project verified, redacted saved web scan facts for the overview renderer."""

from __future__ import annotations

import re
from typing import TypedDict, cast

from fuzzy1337.captured_web import MAX_MARKUP_TOKENS
from fuzzy1337.web_saved_scan import MAX_SAVED_WEB_SCAN_INPUTS

__all__ = ["BuildSavedWebOverview"]

_INVALID_OVERVIEW = "saved web overview requires a verified scan and matching receipt"
_DIGEST = re.compile(r"[0-9a-f]{64}")
_RECORD_ID = re.compile(r"sha256:[0-9a-f]{64}")
_MAX_COOKIE_OCCURRENCES = 128
_PROFILES = {
    "redirect": ("Redirect", "Redirect classification from the saved response."),
    "session": ("Session", "Cookie and form posture from the supplied facts."),
    "cache": ("Cache", "Cache directives from the saved response and supplied sensitivity."),
}
_OBSERVATIONS = {
    "redirect": {
        "https-downgrade": (
            "HTTPS downgrade", "The saved redirect points from HTTPS to HTTP.", 1,
        ),
        "cross-origin-redirect": (
            "Cross-origin redirect", "The saved redirect points to a different origin.", 1,
        ),
        "missing-redirect-location": (
            "Missing redirect location", "The saved redirect has no Location field.", 1,
        ),
    },
    "session": {
        "missing-secure": (
            "Missing Secure", "An applicable cookie is missing the Secure attribute.",
            _MAX_COOKIE_OCCURRENCES,
        ),
        "missing-http-only": (
            "Missing HttpOnly", "An applicable cookie is missing the HttpOnly attribute.",
            _MAX_COOKIE_OCCURRENCES,
        ),
        "missing-explicit-same-site": (
            "Missing explicit SameSite", "An applicable cookie omits the SameSite attribute.",
            _MAX_COOKIE_OCCURRENCES,
        ),
        "invalid-same-site": (
            "Invalid SameSite", "An applicable cookie has an unsupported SameSite value.",
            _MAX_COOKIE_OCCURRENCES,
        ),
        "same-site-none-without-secure": (
            "SameSite=None without Secure",
            "An applicable cookie declares SameSite=None and omits the required Secure flag.",
            _MAX_COOKIE_OCCURRENCES,
        ),
        "http-document": (
            "HTTP form document", "The supplied document URL for a saved form uses HTTP.",
            MAX_MARKUP_TOKENS,
        ),
        "http-submit": (
            "HTTP form submission", "A saved form specifies an HTTP submission destination.",
            MAX_MARKUP_TOKENS,
        ),
        "password-in-get": (
            "Password field in GET form", "A saved form with a password field uses GET.",
            MAX_MARKUP_TOKENS,
        ),
        "cross-origin-submit": (
            "Cross-origin form submission",
            "A saved form specifies a submission destination on a different origin.",
            MAX_MARKUP_TOKENS,
        ),
    },
    "cache": {
        "sensitive-cache-missing-no-store": (
            "Missing no-store", "A response marked sensitive lacks the no-store directive.", 1,
        ),
        "sensitive-cache-explicit-shared": (
            "Shared caching permitted", "A response marked sensitive permits shared caching.", 1,
        ),
    },
}


class OverviewFinding(TypedDict):
    """Present one observation code with its source positions and occurrence total."""

    code: str
    title: str
    detail: str
    positions: list[int]
    occurrences: int


def ApplyDemoContext(
    rows: list[dict[str, object]], inputDigests: tuple[str, ...],
) -> dict[str, object]:
    """Apply controlled synthetic context to a matching ordered list of verified inputs.

    Args:
        rows: Projected rows in the verified input order.
        inputDigests: Exact-byte digests identifying the requested demo inputs.

    Returns:
        Displayed context from the fixed demo fixture, with its labels applied to the rows.

    Raises:
        ValueError: The inputs or row order do not match the bundled context.
    """

    from fuzzy1337.saved_web_demo_context import SavedWebDemoContext

    context = SavedWebDemoContext(inputDigests)

    if context is None:
        raise ValueError(_INVALID_OVERVIEW)

    scenarios = cast(list[dict[str, object]], context["scenarios"])

    for row, scenario in zip(rows, scenarios, strict=True):
        if row["position"] != scenario["position"]:
            raise ValueError(_INVALID_OVERVIEW)

        row.update(label=scenario["label"], detail=scenario["detail"])

    return {key: context[key] for key in ("kind", "title", "description", "hosts")}


def BuildSavedWebOverview(
    scan: dict[str, object], receipt: dict[str, object], *, bundledDemo: bool = False,
) -> dict[str, object]:
    """Build the overview using the reduced scan and verified persistence receipt.

    Args:
        scan: Redacted result produced by ``BuildSavedWebScan`` in input order.
        receipt: Verified persistence receipt corresponding to the supplied scan.
        bundledDemo: Whether the command selected the bundled synthetic input set.

    Returns:
        Renderer fields with controlled descriptions, assessment coverage, grouped
        findings and evidence references. Each input and code pair counts as one
        finding. Occurrences tally all signals, including those from unknown inputs.

    Raises:
        ValueError: Displayed values or aggregates are inconsistent, or bundled demo
            context does not match the ordered input digests.
    """

    if type(scan) is not dict or type(receipt) is not dict or type(bundledDemo) is not bool:
        raise ValueError(_INVALID_OVERVIEW)

    inputs, counts = scan.get("inputs"), scan.get("counts")
    version = scan.get("schema_version")
    evidenceId = receipt.get("evidence_record_id")
    workspaceRevision = receipt.get("workspace_revision")
    modelRevision = receipt.get("model_revision")

    if type(inputs) is not list or not 1 <= len(inputs) <= MAX_SAVED_WEB_SCAN_INPUTS or (
        type(counts) is not dict or type(version) is not int or version != 1
        or scan.get("profile") != "saved-http-posture.v1"
        or scan.get("source_kind") != "operator-supplied"
    ) or (
        type(evidenceId) is not str or not _RECORD_ID.fullmatch(evidenceId)
        or type(workspaceRevision) is not int or workspaceRevision < 0
        or type(modelRevision) is not int or modelRevision < 0
    ):
        raise ValueError(_INVALID_OVERVIEW)

    rows: list[dict[str, object]] = []
    digests: dict[str, None] = {}
    findings: dict[str, OverviewFinding] = {}
    metrics = dict(inputs=len(inputs), assessed=0, unknown=0, findings=0, observations=0)
    outcomes = dict.fromkeys(("flagged", "no-observation", "unknown"), 0)
    profileCounts = {
        profile: dict(inputs=0, assessed=0, unknown=0, findings=0) for profile in _PROFILES
    }

    for position, item in enumerate(inputs, start=1):
        if type(item) is not dict:
            raise ValueError(_INVALID_OVERVIEW)

        rowPosition, profile, status = item.get("position"), item.get("profile"), item.get("status")
        digest, observations = item.get("input_sha256"), item.get("observations")

        if type(rowPosition) is not int or rowPosition != position or (
            type(profile) is not str or profile not in _PROFILES
        ) or (type(status) is not str or status not in ("assessed", "unknown")) or (
            type(digest) is not str or not _DIGEST.fullmatch(digest) or digest in digests
        ) or type(observations) is not dict:
            raise ValueError(_INVALID_OVERVIEW)

        rowObservations: list[dict[str, object]] = []
        descriptions = _OBSERVATIONS[profile]

        if any(type(code) is not str or code not in descriptions for code in observations):
            raise ValueError(_INVALID_OVERVIEW)

        for code in sorted(observations):
            occurrences = observations[code]
            title, detail, limit = descriptions[code]

            if type(occurrences) is not int or not 1 <= occurrences <= limit:
                raise ValueError(_INVALID_OVERVIEW)

            if code not in findings:
                findings[code] = {
                    "code": code, "title": title, "detail": detail,
                    "positions": [], "occurrences": 0,
                }

            findings[code]["positions"].append(position)
            findings[code]["occurrences"] += occurrences
            metrics["observations"] += occurrences
            rowObservations.append({"code": code, "title": title, "occurrences": occurrences})

        if status == "unknown":
            outcome = "unknown"

        else:
            outcome = "flagged" if rowObservations else "no-observation"

        digests[digest] = None
        outcomes[outcome] += 1
        metrics[status] += 1
        metrics["findings"] += len(rowObservations)
        profileCounts[profile]["inputs"] += 1
        profileCounts[profile][status] += 1
        profileCounts[profile]["findings"] += len(rowObservations)
        profileName, detail = _PROFILES[profile]
        rows.append({
            "position": position, "profile": profileName, "label": f"Saved response {position}",
            "detail": detail, "outcome": outcome, "digest": digest, "observations": rowObservations,
        })

    for key in ("assessed", "unknown", "observations"):
        value = counts.get(key)

        if type(value) is not int or value != metrics[key]:
            raise ValueError(_INVALID_OVERVIEW)

    # The persistence receipt counts source observations, one per saved response.
    findingCount, sourceCount = receipt.get("finding_count"), receipt.get("observation_count")

    if type(findingCount) is not int or findingCount != metrics["findings"] or (
        type(sourceCount) is not int or sourceCount != metrics["inputs"]
    ):
        raise ValueError(_INVALID_OVERVIEW)

    context: dict[str, object] = {
        "kind": "supplied", "title": "Selected saved responses",
        "description": "Posture observations from saved responses selected by the operator.",
        "hosts": [],
    }

    if bundledDemo:
        context = ApplyDemoContext(rows, tuple(digests))

    return {
        "context": context,
        "metrics": metrics,
        "profiles": [{"name": _PROFILES[profile][0], **totals}
                     for profile, totals in profileCounts.items() if totals["inputs"]],
        "distribution": [{"status": outcome, "count": count}
                         for outcome, count in outcomes.items()],
        "rows": rows,
        "findings": [findings[code] for code in sorted(findings)],
        "evidence": {"record_id": evidenceId, "workspace_revision": workspaceRevision,
                     "model_revision": modelRevision},
    }
