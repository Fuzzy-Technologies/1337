# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Project verified, redacted saved web scan facts for the overview renderer."""

from __future__ import annotations

import re
from typing import TypedDict, cast

from fuzzy1337.web_saved_scan import ValidateSavedWebScan

__all__ = ["BuildSavedWebOverview"]

_INVALID_OVERVIEW = "saved web overview requires a verified scan and matching receipt"
_RECORD_ID = re.compile(r"sha256:[0-9a-f]{64}")
_PROFILES = {
    "redirect": ("Redirect", "Redirect classification from the saved response."),
    "session": ("Session", "Cookie and form posture from the supplied facts."),
    "session-form": ("Session form", "Static form field presence in supplied session context."),
    "session-url": ("Session URL", "Session parameter names in supplied URL facts."),
    "cache": ("Cache", "Cache directives from the saved response and supplied sensitivity."),
}
_OBSERVATIONS = {
    "redirect": {
        "https-downgrade": (
            "HTTPS downgrade", "The saved redirect points from HTTPS to HTTP.",
        ),
        "cross-origin-redirect": (
            "Cross-origin redirect", "The saved redirect points to a different origin.",
        ),
        "missing-redirect-location": (
            "Missing redirect location", "The saved redirect has no Location field.",
        ),
    },
    "session": {
        "missing-secure": (
            "Missing Secure", "An applicable cookie is missing the Secure attribute.",
        ),
        "missing-http-only": (
            "Missing HttpOnly", "An applicable cookie is missing the HttpOnly attribute.",
        ),
        "missing-explicit-same-site": (
            "Missing explicit SameSite", "An applicable cookie omits the SameSite attribute.",
        ),
        "invalid-same-site": (
            "Invalid SameSite", "An applicable cookie has an unsupported SameSite value.",
        ),
        "same-site-none-without-secure": (
            "SameSite=None without Secure",
            "An applicable cookie declares SameSite=None and omits the required Secure flag.",
        ),
        "http-document": (
            "HTTP form document", "The supplied document URL for a saved form uses HTTP.",
        ),
        "http-submit": (
            "HTTP form submission", "A saved form specifies an HTTP submission destination.",
        ),
        "password-in-get": (
            "Password field in GET form", "A saved form with a password field uses GET.",
        ),
        "cross-origin-submit": (
            "Cross-origin form submission",
            "A saved form specifies a submission destination on a different origin.",
        ),
    },
    "session-form": {
        "no-recognized-hidden-token-field": (
            "Recognized hidden token field absent",
            "The selected static POST form has no enabled hidden input with a recognized token "
            "name. Server-side checks and other token mechanisms are outside this observation.",
        ),
    },
    "session-url": {
        "session-parameter-in-query": (
            "Session name in query", "An applicable URL has a recognized session query name.",
        ),
        "session-parameter-in-path": (
            "Session name in path", "An applicable URL has a recognized session path parameter.",
        ),
    },
    "cache": {
        "sensitive-cache-missing-no-store": (
            "Missing no-store", "A response marked sensitive lacks the no-store directive.",
        ),
        "sensitive-cache-explicit-shared": (
            "Shared caching permitted", "A response marked sensitive permits shared caching.",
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

    if type(receipt) is not dict or type(bundledDemo) is not bool:
        raise ValueError(_INVALID_OVERVIEW)

    try:
        snapshot = ValidateSavedWebScan(scan)

    except ValueError:
        raise ValueError(_INVALID_OVERVIEW) from None

    inputs = cast(list[dict[str, object]], snapshot["inputs"])
    evidenceId = receipt.get("evidence_record_id")
    workspaceRevision = receipt.get("workspace_revision")
    modelRevision = receipt.get("model_revision")

    if (
        type(evidenceId) is not str or not _RECORD_ID.fullmatch(evidenceId)
        or type(workspaceRevision) is not int or workspaceRevision < 0
        or type(modelRevision) is not int or modelRevision < 0
    ):
        raise ValueError(_INVALID_OVERVIEW)

    rows: list[dict[str, object]] = []
    digests: list[str] = []
    findings: dict[str, OverviewFinding] = {}
    metrics = dict(inputs=len(inputs), assessed=0, unknown=0, findings=0, observations=0)
    outcomes = dict.fromkeys(("flagged", "no-observation", "unknown"), 0)
    profileCounts = {
        profile: dict(inputs=0, assessed=0, unknown=0, findings=0) for profile in _PROFILES
    }

    for position, item in enumerate(inputs, start=1):
        profile = cast(str, item["profile"])
        status = cast(str, item["status"])
        digest = cast(str, item["input_sha256"])
        observations = cast(dict[str, int], item["observations"])
        rowObservations: list[dict[str, object]] = []
        descriptions = _OBSERVATIONS[profile]

        for code in sorted(observations):
            occurrences = observations[code]
            title, detail = descriptions[code]

            if code not in findings:
                findings[code] = {
                    "code": code, "title": title, "detail": detail,
                    "positions": [], "occurrences": 0,
                }

            findings[code]["positions"].append(position)
            findings[code]["occurrences"] += occurrences
            metrics["observations"] += occurrences
            rowObservations.append({"code": code, "title": title, "occurrences": occurrences})

        if status in {"unknown", "not-applicable"}:
            outcome = status

        else:
            outcome = "flagged" if rowObservations else "no-observation"

        digests.append(digest)
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
        metrics[status] = metrics.get(status, 0) + 1
        metrics["findings"] += len(rowObservations)
        profileCounts[profile]["inputs"] += 1
        profileCounts[profile][status] = profileCounts[profile].get(status, 0) + 1
        profileCounts[profile]["findings"] += len(rowObservations)
        profileName, detail = _PROFILES[profile]
        rows.append({
            "position": position, "profile": profileName, "label": f"Saved response {position}",
            "detail": detail, "outcome": outcome, "digest": digest, "observations": rowObservations,
        })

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
