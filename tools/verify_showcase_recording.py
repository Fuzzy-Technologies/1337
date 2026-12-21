# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Check custody and declared timing for explicitly selected saved showcase assets."""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Mapping, Sequence
from io import BytesIO
from pathlib import Path
from typing import Any

from fuzzy1337.artifact_inputs import (
    MAX_ARTIFACT_FILE_BYTES,
    ArtifactFile,
    ArtifactNames,
    ArtifactPathInfo,
    PhysicalIdentity,
    ReadArtifactFile,
)
from fuzzy1337.evidence import RejectManifestConstant, RequireEvidenceDigest, UniqueManifestObject

_ROLES = ("recording", "transcript", "graph_before", "graph_after")
_PHASES = ("startup", "discovery", "graph", "complete")
_MAX_MANIFEST_BYTES = 16 * 1024
_MAX_DURATION_MS = 24 * 60 * 60 * 1000
_Identity = tuple[int, int, int, int, int]


def _ReadManifest(path: Path, digest: str) -> dict[str, Any]:
    """Decode only bounded, hash-matched metadata with unique fields."""

    content = BytesIO()
    # The reader's logical name is independent of the selected local manifest filename.
    record = ReadArtifactFile(
        path, "recording-manifest.json", content, max_bytes=_MAX_MANIFEST_BYTES,
    )

    if record.sha256 != digest:
        raise ValueError("Pinned recording manifest digest differs.")

    document = json.loads(
        content.getvalue().decode("utf-8"), object_pairs_hook=UniqueManifestObject,
        parse_constant=RejectManifestConstant,
    )

    if not isinstance(document, dict) or set(document) != {
        "schema_version", "source_commit", "scenario_sha256", "run_id", "outcome",
        "durations_ms", "artifacts",
    } or type(document["schema_version"]) is not int or document["schema_version"] != 1:
        raise ValueError("Recording manifest schema differs.")

    return document


def _ParseArtifacts(values: object, manifestName: str) -> dict[str, ArtifactFile]:
    """Select only typed, distinct flat artifacts under a single aggregate byte bound."""

    if not isinstance(values, dict) or values.keys() - set(_ROLES):
        raise ValueError("Recording artifact roles differ.")

    files = {}

    for role, value in values.items():
        if not isinstance(value, dict) or set(value) != {"name", "size_bytes", "sha256"}:
            raise ValueError("Recording artifact schema differs.")

        record = ArtifactFile(value["name"], value["size_bytes"], value["sha256"])

        if "/" in record.name or record.size_bytes == 0:
            raise ValueError("Recording artifact must be a nonempty file beside the manifest.")

        files[role] = record

    names = ArtifactNames(value.name for value in files.values())

    if manifestName.casefold() in {name.casefold() for name in names}:
        raise ValueError("Recording manifest cannot also name a selected artifact.")

    if sum(record.size_bytes for record in files.values()) > MAX_ARTIFACT_FILE_BYTES:
        raise ValueError("Recording artifacts exceed the aggregate byte limit.")

    return files


def _Timing(values: object, budgets: Mapping[str, int]) -> tuple[str, dict[str, int | None]]:
    """Assess fixed stages using independent limits and honest unknown values."""

    if not isinstance(values, dict) or values.keys() - set(_PHASES) or any(
        value is not None and (type(value) is not int or not 0 <= value <= _MAX_DURATION_MS)
        for value in values.values()
    ):
        raise ValueError("Recording durations are invalid.")

    durations = {phase: values.get(phase) for phase in _PHASES}
    complete = durations["complete"]

    if complete is not None and sum(durations[phase] or 0 for phase in _PHASES[:-1]) > complete:
        raise ValueError("Recorded phases exceed the complete duration.")

    if any(value is not None and value > budgets[phase] for phase, value in durations.items()):
        return "exceeded", durations

    measured = all(value is not None for value in durations.values())
    status = "within_budget" if measured else "unknown"

    return status, durations


def _FileIdentity(path: Path) -> _Identity | None:
    """Observe a regular singly linked file, preserving a distinctly missing path."""

    try:
        path.lstat()

    except FileNotFoundError:
        return None

    return PhysicalIdentity(ArtifactPathInfo(path))


def _DirectoryIdentity(path: Path) -> _Identity:
    """Require a physical directory identity and keep its mutation metadata."""

    info = ArtifactPathInfo(path, directory=True)

    if not info.st_ino:
        raise ValueError("Recording directory lacks an observable physical identity.")

    return PhysicalIdentity(info)


def _VerifyArtifactSet(
    manifest: Path, manifestIdentity: _Identity, directoryIdentity: _Identity,
    files: dict[str, ArtifactFile],
) -> dict[str, str]:
    """Compare initial and final observations across the quiescent owner directory."""

    directory = manifest.parent
    observed: dict[Path, _Identity | None] = {manifest: manifestIdentity}
    seen = {manifestIdentity[:2]}
    selected = {role: directory / expected.name for role, expected in files.items()}
    statuses = dict.fromkeys(_ROLES, "missing")

    for role, path in selected.items():
        try:
            identity = _FileIdentity(path)
            observed[path] = identity

            if identity is not None:
                physical = identity[:2]

                if physical in seen:
                    statuses[role] = "invalid"

                seen.add(physical)

        except (OSError, ValueError):
            statuses[role] = "invalid"

    for role, expected in files.items():
        path = selected[role]

        if statuses[role] == "invalid" or observed[path] is None:
            continue

        try:
            actual = ReadArtifactFile(path, expected.name, max_bytes=expected.size_bytes)
            statuses[role] = "verified" if actual == expected else "invalid"

        except (OSError, ValueError):
            statuses[role] = "invalid"

    if any(_FileIdentity(path) != original for path, original in observed.items()) or (
        _DirectoryIdentity(directory) != directoryIdentity
    ):
        raise ValueError("Recording selection changed during custody verification.")

    return statuses


def VerifyRecording(
    manifest: Path, *, manifestSha256: str, sourceCommit: str, scenarioSha256: str,
    runId: str, budgets: Mapping[str, int],
) -> dict[str, object]:
    """Verify one owner-supplied recording without interpreting or performing the run.

    Args:
        manifest: Explicit path to the saved schema-v1 manifest.
        manifestSha256: Manifest digest from independent handoff evidence.
        sourceCommit: Independently expected full source commit.
        scenarioSha256: Independently expected scenario file digest.
        runId: Independently expected run identity.
        budgets: Independently chosen positive millisecond limits for the four phases.

    Returns:
        Custody status, recorded outcome, timing status, and unassessed canonical acceptance.
    """

    result: dict[str, object] = {
        "schema_version": 1, "custody": "invalid", "recorded_outcome": "unknown",
        "timing": "unknown", "canonical_acceptance": "unassessed", "selection": None,
        "artifacts": {}, "durations_ms": None, "budgets_ms": None,
    }

    try:
        RequireEvidenceDigest(manifestSha256)
        RequireEvidenceDigest(scenarioSha256)
        thresholds = dict(budgets)

        if (
            re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", sourceCommit) is None
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", runId) is None
            or thresholds.keys() != set(_PHASES)
            or any(type(value) is not int or not 1 <= value <= _MAX_DURATION_MS
                   for value in thresholds.values())
        ):
            return result

        path = manifest.absolute()
        directoryIdentity = _DirectoryIdentity(path.parent)
        manifestIdentity = _FileIdentity(path)

        if manifestIdentity is None:
            result["custody"] = "missing"

            return result

        document = _ReadManifest(path, manifestSha256)
        outcome = document["outcome"]

        if (
            (document["source_commit"], document["scenario_sha256"], document["run_id"])
            != (sourceCommit, scenarioSha256, runId)
            or outcome not in ("completed", "failed", "unknown")
        ):
            return result

        files = _ParseArtifacts(document["artifacts"], path.name)
        timing, durations = _Timing(document["durations_ms"], thresholds)
        artifacts = _VerifyArtifactSet(path, manifestIdentity, directoryIdentity, files)
        statuses = set(artifacts.values())
        custody = next(
            status for status in ("invalid", "missing", "verified") if status in statuses
        )
        result.update(
            custody=custody, recorded_outcome=outcome, timing=timing, artifacts=artifacts,
            durations_ms=durations, budgets_ms=thresholds,
            selection={
                "source_commit": sourceCommit, "scenario_sha256": scenarioSha256,
                "run_id": runId, "manifest_sha256": manifestSha256,
            },
        )

    except (OSError, ValueError, TypeError, RecursionError):
        pass

    return result


def Main(argv: Sequence[str] | None = None) -> int:
    """Emit bounded recording verification metadata and its local check status.

    Args:
        argv: Optional explicit command arguments.

    Returns:
        Zero for verified custody with a recorded completion within the supplied budgets.
    """

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--manifest-sha256", required=True, action="append")
    parser.add_argument("--source-commit", required=True, action="append")
    parser.add_argument("--scenario-sha256", required=True, action="append")
    parser.add_argument("--run-id", required=True, action="append")

    for phase in _PHASES:
        parser.add_argument(f"--{phase}-ms", required=True, type=int, action="append")

    args = parser.parse_args(argv)
    pins = (args.manifest_sha256, args.source_commit, args.scenario_sha256, args.run_id)
    limits = {phase: getattr(args, phase + "_ms") for phase in _PHASES}

    if any(len(values) != 1 for values in (*pins, *limits.values())):
        parser.error("each recording pin and phase limit must be supplied exactly once")

    result = VerifyRecording(
        args.manifest, manifestSha256=args.manifest_sha256[0], sourceCommit=args.source_commit[0],
        scenarioSha256=args.scenario_sha256[0], runId=args.run_id[0],
        budgets={phase: values[0] for phase, values in limits.items()},
    )
    print(json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False))

    return 0 if (result["custody"], result["recorded_outcome"], result["timing"]) == (
        "verified", "completed", "within_budget",
    ) else 1


if __name__ == "__main__":
    raise SystemExit(Main())
