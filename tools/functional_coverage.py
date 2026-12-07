# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Summarize declared 1337Scope coverage from explicitly selected local reports."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from fuzzy1337.adapters.contracts import RequireIdentifier
from fuzzy1337.functional_metrics import FunctionalRun, ScenarioOracle, ScoreRun, SerializeReport
from tools.compare_functional_reports import (
    CompareReports,
    DecodeInventory,
    DecodeReport,
    OracleIdentity,
    ReadReport,
    Selection,
    UniqueObject,
)

MAX_SELECTIONS = 8
TRACKS = ("native", "provider", "contract")
COVERAGE_VERSION = 1
PROFILE_CATALOG = "labs/scope-coverage.v1.json"
_INPUT_ERRORS = (OSError, OverflowError, RecursionError, TypeError, ValueError)
_INVENTORY_ERRORS = (*_INPUT_ERRORS, KeyError)


@dataclass(frozen=True, slots=True)
class CoverageSource:
    """Carry a selected scanner, caller declarations and exact saved report bytes."""

    declaredTrack: str
    scannerId: str
    selection: Selection
    raw: bytes

    def __post_init__(self) -> None:
        """Reject unknown track names or ambiguous scanner identifiers."""

        if self.declaredTrack not in TRACKS:
            raise ValueError("unsupported coverage track declaration")

        RequireIdentifier(self.scannerId, "scanner identifier")


def ReadInventoryRecord(repository: Path, relativePath: str) -> tuple[dict[str, Any], str]:
    """Read exact versioned catalog metadata within the checkout.

    Args:
        repository: Resolved checkout root.
        relativePath: Catalog or oracle source relative to the checkout.

    Returns:
        Decoded metadata and the SHA-256 digest of its original bytes.
    """

    path = repository / relativePath

    if not path.resolve().is_relative_to(repository):
        raise ValueError("inventory source must stay inside the checkout")

    raw = ReadReport(path)
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=UniqueObject)

    if not isinstance(value, dict) or type(value.get("schema_version")) is not int:
        raise ValueError("expected a versioned inventory record")

    if value["schema_version"] != 1:
        raise ValueError("unsupported inventory record version")

    return value, hashlib.sha256(raw).hexdigest()


def InventoryCases(oracle: dict[str, Any], groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Project selected oracle facts without copying request targets into coverage.

    Args:
        oracle: Versioned source oracle metadata.
        groups: Catalog selectors and case identity fields.

    Returns:
        Separately named expectations and assessment states from the selected groups.

    Raises:
        ValueError: A case shape or expectation is invalid, a selector matches no rows,
            or case identities are missing or ambiguous.
    """

    cases = []

    for selection in groups:
        group = selection["group"]
        family = selection.get("family")
        identity = selection.get("id_fields", ())
        expectation = selection.get("expectation")
        rows = oracle[group]
        previousCount = len(cases)

        if not isinstance(rows, list):
            raise ValueError("coverage oracle case groups must be arrays")

        for index, row in enumerate(rows, 1):
            if not isinstance(row, dict):
                raise ValueError("coverage oracle cases must be objects")

            if family is not None and row["family"] != family:
                continue

            expected = row[expectation] if expectation else None
            failure = row.get("expected_error")
            assessed = row.get("assessed", failure is None)

            if failure is not None:
                RequireIdentifier(failure, "inventory oracle failure identifier")

            if (
                (expected is not None and type(expected) is not bool)
                or type(assessed) is not bool
                or (failure is not None and assessed)
            ):
                raise ValueError("invalid inventory oracle expectation")

            cases.append({
                "case_id": ".".join(row[field] for field in identity) or f"{group}.{index}",
                "oracle_group": group,
                "expected_assessed": assessed,
                "expected_match": expected if assessed else None,
                "expected_error": failure,
            })

        if len(cases) == previousCount:
            raise ValueError("coverage selector must match at least one oracle row")

    if not cases or len({case["case_id"] for case in cases}) != len(cases):
        raise ValueError("inventory cases must be nonempty and uniquely identified")

    return cases


def BuildProfileInventory(repository: Path) -> dict[str, Any]:
    """Generate the registered profile inventory from its versioned independent oracles.

    Args:
        repository: Checkout containing the inventory catalog and source oracles.

    Returns:
        Derived case declarations, source digests and historical references.
    """

    repository = repository.resolve()
    catalog, digest = ReadInventoryRecord(repository, PROFILE_CATALOG)
    profiles = {}
    sources = {}

    for entry in catalog["profiles"]:
        profileId = entry["profile_id"]
        track = entry["track"]
        scannerId = entry["scanner_id"]
        RequireIdentifier(scannerId, "scanner identifier")
        Selection("inventory", profileId)

        if profileId in profiles or track not in TRACKS:
            raise ValueError("invalid registered coverage profile")

        if "cohort" in entry and entry["cohort"] not in catalog["historical_cohorts"]:
            raise ValueError("unknown historical evidence cohort")

        path = entry["oracle_source"]

        if path not in sources:
            sources[path] = ReadInventoryRecord(repository, path)

        oracle, oracleDigest = sources[path]
        metadata = {key: oracle[key] for key in (
            "target_pack", "target_version", "provenance", "pack_id", "source_revision",
        ) if key in oracle}
        profiles[profileId] = entry | {
            "cases": InventoryCases(oracle, entry["cases"]),
            "oracle_sha256": oracleDigest,
            "target": metadata,
            "evidence_status": "historical-reference",
        }

    return catalog | {
        "kind": "functional-profile-inventory",
        "catalog_sha256": digest,
        "acceptance_verified": False,
        "profiles": [profiles[profileId] for profileId in sorted(profiles)],
    }


def CoverageCase(
    catalog: ScenarioOracle, source: ScenarioOracle | None, run: FunctionalRun | None,
) -> dict[str, Any]:
    """Describe oracle compatibility, execution, evidence and finite scoring separately.

    Args:
        catalog: Expected declaration for the case.
        source: Original saved report declaration for the case, if present.
        run: Original selected scanner and release record, if present.

    Returns:
        Per-case coverage bounded by the compatible finite oracle.
    """

    catalogHash = OracleIdentity(catalog)
    sourceHash = OracleIdentity(source) if source else None
    oracleState = "compatible"

    if source is None:
        oracleState = "absent-scenario"

    elif (catalog.target_pack, catalog.target_version) != (
        source.target_pack, source.target_version,
    ):
        oracleState = "target-mismatch"

    elif sourceHash != catalogHash:
        oracleState = "oracle-mismatch"

    metrics = ScoreRun(source, run) if source is not None and run is not None else None
    scoreReason = oracleState if oracleState != "compatible" else "not-run"
    counts = None

    if oracleState == "compatible" and metrics is not None:
        scoreReason = str(metrics["accuracy_reason"])

        if metrics["accuracy_available"]:
            counts = {key: metrics[key] for key in ("tp", "fp", "fn", "tn")}

    detections = sorted(set(run.detected_checks)) if run else None
    checks = []

    for check in sorted(catalog.checks, key=lambda item: item.identifier):
        observed = None

        if check.applicable and oracleState == "compatible" and detections is not None:
            if check.identifier in detections:
                observed = True

            elif counts is not None:
                observed = False

        checks.append(asdict(check) | {"detected": observed})

    return {
        "scenario_id": catalog.identifier,
        "target_pack": catalog.target_pack,
        "target_version": catalog.target_version,
        "target_provenance": catalog.provenance,
        "catalog_oracle_sha256": catalogHash,
        "source_oracle_sha256": sourceHash,
        "oracle_state": oracleState,
        "run_state": run.status.value if run else "not-run" if source else "unknown",
        "duration_seconds": run.duration_seconds if run else None,
        "detected_checks": detections,
        "unexpected_detections": metrics["unexpected_detections"] if metrics else None,
        "checks": checks,
        "score_reason": scoreReason,
        "finite_counts": counts,
        "retained_evidence": None if run is None or metrics is None else {
            "roles": sorted(item.role for item in run.evidence),
            "missing_roles": metrics["missing_evidence"],
            "completeness": metrics["evidence_completeness"],
        },
    }


def BuildCoverage(catalog: bytes, selections: Sequence[CoverageSource]) -> dict[str, Any]:
    """Bind original reports and project them onto one independently chosen oracle catalog.

    Args:
        catalog: Original saved functional report carrying the expected scenario definitions.
        selections: Exact saved reports and declared scanner, release, profile and track.

    Returns:
        Deterministic saved-report identity and per-selection coverage.
    """

    if not 1 <= len(selections) <= MAX_SELECTIONS:
        raise ValueError("invalid number of coverage selections")

    catalogOracles, _ = DecodeInventory(catalog)

    if not catalogOracles:
        raise ValueError("coverage catalog has no scenarios")

    selected = {}
    tracks: dict[str, str] = {}

    for source in selections:
        if tracks.setdefault(source.scannerId, source.declaredTrack) != source.declaredTrack:
            raise ValueError("conflicting coverage track declarations")

        digest = hashlib.sha256(source.raw).hexdigest()
        key = (source.declaredTrack, source.scannerId, source.selection.release_id,
               source.selection.profile_id, digest)

        if key in selected:
            raise ValueError("duplicate coverage selection")

        oracles, runs = DecodeReport(source.raw, source.scannerId, source.selection)
        selected[key] = {
            "declared_track": source.declaredTrack,
            "scanner_id": source.scannerId,
            "release_id": source.selection.release_id,
            "declared_profile_id": source.selection.profile_id,
            "report_sha256": digest,
            "unlisted_scenario_ids": sorted(oracles.keys() - catalogOracles.keys()),
            "scenarios": [CoverageCase(oracle, oracles.get(scenarioId), runs.get(scenarioId))
                          for scenarioId, oracle in sorted(catalogOracles.items())],
        }

    return {
        "kind": "functional-report-coverage",
        "schema_version": COVERAGE_VERSION,
        "catalog_sha256": hashlib.sha256(catalog).hexdigest(),
        "acceptance_verified": False,
        "selections": [selected[key] for key in sorted(selected)],
    }


def BuildCoverageComparison(baseline: CoverageSource, candidate: CoverageSource) -> dict[str, Any]:
    """Compare two saved selections within one declared evidence track.

    Args:
        baseline: Original saved baseline report and its selection.
        candidate: Original saved candidate report and its selection.

    Returns:
        The exact two-report comparison scoped to the shared declared track.

    Raises:
        ValueError: The selections use different tracks or scanners, or a report is invalid.
    """

    if (baseline.declaredTrack, baseline.scannerId) != (
        candidate.declaredTrack, candidate.scannerId,
    ):
        raise ValueError("coverage comparison requires a shared track and scanner")

    return {
        "kind": "functional-coverage-comparison",
        "schema_version": COVERAGE_VERSION,
        "declared_track": baseline.declaredTrack,
        "acceptance_verified": False,
        "comparison": CompareReports(
            baseline.raw, candidate.raw, baseline.scannerId, baseline.selection,
            candidate.selection,
        ),
    }


def Main(argv: Sequence[str] | None = None) -> int:
    """Emit coverage JSON or report a refusal without displaying input data.

    Args:
        argv: Optional explicit command-line arguments.

    Returns:
        Zero on successful output or two on refusal.
    """

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path, nargs="?", help="saved oracle declarations report")
    parser.add_argument("--selection", action="append", nargs=5, default=[],
                        metavar=("REPORT", "TRACK", "SCANNER", "RELEASE", "PROFILE"))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--inventory", action="store_true", help="show the profile catalog")
    mode.add_argument("--compare", action="store_true", help="compare two ordered selections")
    args = parser.parse_args(argv)

    if args.inventory:
        if args.catalog or args.selection:
            parser.error("--inventory takes no saved report inputs")

        try:
            inventory = BuildProfileInventory(Path(__file__).resolve().parents[1])
            sys.stdout.write(SerializeReport(inventory))

        except _INVENTORY_ERRORS:
            print("Invalid or unreadable checkout profile catalog.", file=sys.stderr)
            return 2

        return 0

    if args.compare:
        if args.catalog is not None or len(args.selection) != 2:
            parser.error("--compare takes exactly two --selection arguments and no catalog")

    elif args.catalog is None or not args.selection:
        parser.error("a catalog and at least one --selection are required")

    if len(args.selection) > MAX_SELECTIONS:
        print("Too many coverage selections.", file=sys.stderr)
        return 2

    try:
        catalog = None if args.compare else ReadReport(args.catalog)
        selections = [CoverageSource(track, scannerId, Selection(releaseId, profileId),
                                     ReadReport(Path(path)))
                      for path, track, scannerId, releaseId, profileId in args.selection]
        report = (BuildCoverageComparison(selections[0], selections[1]) if catalog is None
                  else BuildCoverage(catalog, selections))
        serialized = SerializeReport(report)

    except _INPUT_ERRORS:
        message = ("Invalid or unreadable coverage comparison selection." if args.compare
                   else "Invalid or unreadable coverage catalog, report or selection.")
        print(message, file=sys.stderr)
        return 2

    sys.stdout.write(serialized)
    return 0


if __name__ == "__main__":
    raise SystemExit(Main())
