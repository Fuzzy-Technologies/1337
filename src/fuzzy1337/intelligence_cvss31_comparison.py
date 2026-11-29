# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Compare source-attributed CVSS 3.1 scores with derived Base calculations offline."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import cast

from fuzzy1337.evidence import RequireEvidenceDigest
from fuzzy1337.intelligence import IntelligenceFeed, IntelligenceIdentifier
from fuzzy1337.intelligence_acquisition import LoadAcquiredSnapshot
from fuzzy1337.intelligence_cvss31_base import CalculateCvss31Base

__all__ = ["CompareRetainedCvss31Base"]

_BASE_METRICS = frozenset(("AV", "AC", "PR", "UI", "S", "C", "I", "A"))


def CompareRetainedCvss31Base(
    workspaceRoot: Path, snapshotRecordReference: str, expectedSourceSha256: str, cveId: str,
) -> dict[str, object]:
    """Compare each v3.1 assessment on one explicitly selected original CVE record.

    Args:
        workspaceRoot: Existing original or relocated owning workspace.
        snapshotRecordReference: Exact retained intelligence-snapshot evidence manifest ID.
        expectedSourceSha256: Independently selected SHA-256 of the original CVE bytes.
        cveId: Exact canonical CVE identifier expected in the selected snapshot.

    Returns:
        Original source identities and separate asserted and calculated Base values for every
        v3.1 assessment, retaining assessor attribution and multiplicity. An accepted CVE
        record without a v3.1 assessment has an empty comparison list.

    Raises:
        ValueError: Selected record, original source pin, or stored acquisition does not match.
        EvidenceError: Original acquisition evidence is missing, unsafe, or corrupt.
        OSError: The owning workspace or evidence storage cannot be read.
    """

    if not all(type(value) is str for value in (
        snapshotRecordReference, expectedSourceSha256, cveId,
    )):
        raise ValueError("CVSS Base comparison requires exact text selections")

    identifier = IntelligenceIdentifier(cveId)

    if not identifier.startswith("CVE-"):
        raise ValueError("CVSS Base comparison requires an exact CVE identifier")

    RequireEvidenceDigest(expectedSourceSha256)
    snapshot = LoadAcquiredSnapshot(workspaceRoot, snapshotRecordReference)

    if snapshot.feed is not IntelligenceFeed.CVE or (
        snapshot.evidence.sha256 != expectedSourceSha256
    ):
        raise ValueError("CVSS Base comparison requires the selected original CVE source")

    record = next((item for item in snapshot.records if item.identifier == identifier), None)

    if record is None:
        raise ValueError("selected CVE is absent from the retained snapshot")

    assessments = cast(tuple[Mapping[str, object], ...], record.data["cvss"])
    comparisons = []

    for assessment in assessments:
        if assessment["version"] != "3.1":
            continue

        original = cast(str, assessment["vector"])
        base = "/".join(part for part in original.split("/")[1:]
                        if part.partition(":")[0] in _BASE_METRICS)
        result = CalculateCvss31Base("CVSS:3.1/" + base)
        assertedScore = assessment["base_score"]
        comparisons.append({
            "assessor": assessment["assessor"],
            "asserted_vector": original,
            "asserted_base_score": assertedScore,
            "calculated_base": result.ToDict(),
            "agrees": assertedScore == result.baseScoreTenths / 10,
        })

    return {
        "schema_version": 1,
        "cve_id": identifier,
        "record_state": record.data["state"],
        "record_reference": record.Reference(),
        "snapshot_record_reference": snapshotRecordReference,
        "snapshot_reference": snapshot.Reference(),
        "source_sha256": snapshot.evidence.sha256,
        "source": snapshot.source.ToDict(),
        "comparisons": comparisons,
    }
