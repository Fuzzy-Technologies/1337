# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify custody of inert local fixtures without launching the showcase."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from tools import verify_showcase_recording as verifier
from tools.verify_showcase_recording import Main, VerifyRecording

_SOURCE = "1" * 40
_SCENARIO = "2" * 64
_RUN_ID = "demo-recording-01"
_BUDGETS = dict(startup=200, discovery=100, graph=30, complete=500)
_ROLES = ("recording", "transcript", "graph_before", "graph_after")


def _CreateRecording(root: Path) -> dict:
    """Write opaque bytes whose only meaning is their manifest identity."""

    records = {}

    for role in _ROLES:
        raw = f"inert {role}".encode()
        filename = role + ".bin"
        (root / filename).write_bytes(raw)
        records[role] = {
            "name": filename, "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
        }

    return {
        "schema_version": 1, "source_commit": _SOURCE, "scenario_sha256": _SCENARIO,
        "run_id": _RUN_ID, "outcome": "completed",
        "durations_ms": dict(startup=20, discovery=40, graph=10, complete=90),
        "artifacts": records,
    }


def _Save(root: Path, document: dict) -> tuple[Path, str]:
    """Save the selected manifest and return its independent test pin."""

    path = root / "recording.json"
    raw = json.dumps(document).encode()
    path.write_bytes(raw)

    return path, hashlib.sha256(raw).hexdigest()


def _Verify(path: Path, digest: str, **pins: str) -> dict[str, object]:
    """Apply known review pins with optional deliberate mismatches."""

    selected = dict(manifestSha256=digest, sourceCommit=_SOURCE, scenarioSha256=_SCENARIO,
                    runId=_RUN_ID) | pins

    return VerifyRecording(path, **selected, budgets=_BUDGETS)


def _Arguments(path: Path, digest: str) -> list[str]:
    """Provide an explicitly pinned CLI selection and all four limits."""

    return [
        str(path), "--manifest-sha256", digest, "--source-commit", _SOURCE,
        "--scenario-sha256", _SCENARIO, "--run-id", _RUN_ID,
        "--startup-ms", "200", "--discovery-ms", "100", "--graph-ms", "30", "--complete-ms", "500",
    ]


def test_ExactRecordingReusesBoundedCustodyAndEmitsNoPayload(tmp_path, capsys):
    """Verify manifest and four artifacts while preserving unassessed acceptance."""

    path, digest = _Save(tmp_path, _CreateRecording(tmp_path))
    before = {item.name: item.read_bytes() for item in tmp_path.iterdir()}
    exitCode = Main(_Arguments(path, digest))
    output = capsys.readouterr().out
    metadata = json.loads(output)
    assert exitCode == 0 and metadata == {
        "schema_version": 1, "custody": "verified", "recorded_outcome": "completed",
        "timing": "within_budget", "canonical_acceptance": "unassessed",
        "durations_ms": dict(startup=20, discovery=40, graph=10, complete=90),
        "budgets_ms": _BUDGETS,
        "selection": {
            "source_commit": _SOURCE, "scenario_sha256": _SCENARIO,
            "run_id": _RUN_ID, "manifest_sha256": digest,
        },
        "artifacts": dict.fromkeys(_ROLES, "verified"),
    }, "The local custody result must leave the canonical run unassessed."
    assert before == {item.name: item.read_bytes() for item in tmp_path.iterdir()}, (
        "A custody check must not modify the owner-provided files."
    )
    assert "inert" not in output and ".bin" not in output, "Asset data and names must stay local."


@pytest.mark.parametrize("localName", ["Recording manifest (1).json", "D\u00e9mo recording.json"])
def test_RelocatedManifestKeepsItsExactRecordingIdentity(tmp_path, capsys, localName):
    """Keep the same review result after a local directory move and manifest rename."""

    original = tmp_path / "original"
    original.mkdir()
    path, digest = _Save(original, _CreateRecording(original))
    assert Main(_Arguments(path, digest)) == 0, "The original bundle must verify."
    expected = capsys.readouterr().out
    relocated = original.rename(tmp_path / "downloaded files")
    renamed = (relocated / path.name).rename(relocated / localName)
    before = {item.name: item.read_bytes() for item in relocated.iterdir()}

    assert Main(_Arguments(renamed, digest)) == 0, "The manifest's local name is not its identity."
    assert capsys.readouterr().out == expected and before == {
        item.name: item.read_bytes() for item in relocated.iterdir()
    }, "Renaming the selected manifest must preserve the evidence bytes and verification output."


@pytest.mark.parametrize("alias", ["recording.json", "RECORDING.JSON"])
def test_ManifestNameCannotAlsoBeAnArtifact(tmp_path, alias):
    """Keep the manifest separate from asset names even on case-insensitive filesystems."""

    document = _CreateRecording(tmp_path)
    document["artifacts"]["recording"]["name"] = alias
    path, digest = _Save(tmp_path, document)

    assert _Verify(path, digest)["custody"] == "invalid", (
        "A selected manifest basename must remain unavailable as a portable asset name."
    )


@pytest.mark.parametrize("option,replacement", [
    ("--manifest-sha256", "3" * 64), ("--source-commit", "3" * 40),
    ("--scenario-sha256", "3" * 64), ("--run-id", "different-run"),
    ("--startup-ms", "210"), ("--discovery-ms", "110"),
    ("--graph-ms", "40"), ("--complete-ms", "510"),
])
@pytest.mark.parametrize("sameValue", [False, True])
def test_RepeatedRecordingOptionsStopBeforeVerification(
    tmp_path, capsys, monkeypatch, option, replacement, sameValue,
):
    """Reject conflicting or identical duplicate controls before a path can be observed."""

    def RefuseVerification(*args, **kwargs):
        """Fail if ambiguous CLI arguments reach the recording verifier."""

        pytest.fail("Repeated review controls reached verification.")

    monkeypatch.setattr(verifier, "VerifyRecording", RefuseVerification)
    arguments = _Arguments(tmp_path / "recording.json", "4" * 64)
    supplied = arguments[arguments.index(option) + 1]
    repeated = [option, supplied] if sameValue else [f"{option}={replacement}"]

    with pytest.raises(SystemExit) as failure:
        Main([*arguments, *repeated])

    output = capsys.readouterr()
    assert failure.value.code == 2 and output.out == "" and (
        "each recording pin and phase limit must be supplied exactly once" in output.err
    ), "Repeated controls must report argument error before emitting any custody result."


@pytest.mark.parametrize(("pin", "wrong"), [
    ("manifestSha256", "3" * 64), ("sourceCommit", "3" * 40),
    ("scenarioSha256", "3" * 64), ("runId", "different-run"),
])
def test_IndependentPinsRejectSwappedRun(tmp_path, pin, wrong):
    """Refuse to evaluate artifact claims outside the independently selected run."""

    path, digest = _Save(tmp_path, _CreateRecording(tmp_path))
    result = _Verify(path, digest, **{pin: wrong})
    assert result["custody"] == "invalid" and result["artifacts"] == {}, (
        "A wrong manifest, source, scenario, or run pin must invalidate selection."
    )


@pytest.mark.parametrize("remove", ["manifest", "declared_asset", "absent_role"])
def test_MissingRecordingStaysMissing(tmp_path, remove):
    """Distinguish files and roles that are absent from accepted evidence."""

    document = _CreateRecording(tmp_path)

    if remove == "absent_role":
        del document["artifacts"]["recording"]

    path, digest = _Save(tmp_path, document)

    if remove == "manifest":
        path.unlink()

    if remove == "declared_asset":
        (tmp_path / "recording.bin").unlink()

    result = _Verify(path, digest)
    assert result["custody"] == "missing" and result["canonical_acceptance"] == "unassessed", (
        "Missing recordings must stay missing and cannot certify acceptance."
    )


@pytest.mark.parametrize("change", ["bytes", "duplicate", "traversal"])
def test_AlteredArtifactIsInvalid(tmp_path, change):
    """Reject tampered content and unsafe or ambiguous artifact declarations."""

    document = _CreateRecording(tmp_path)

    if change == "bytes":
        asset = tmp_path / "recording.bin"
        asset.write_bytes(b"!" * asset.stat().st_size)

    elif change == "duplicate":
        document["artifacts"]["transcript"] = document["artifacts"]["recording"]

    else:
        document["artifacts"]["recording"]["name"] = "../outside.bin"

    path, digest = _Save(tmp_path, document)
    assert _Verify(path, digest)["custody"] == "invalid", "Bad bytes or filenames were accepted."


@pytest.mark.parametrize(("outcome", "durations", "timing"), [
    ("failed", {"complete": 90}, "unknown"),
    ("unknown", {"complete": 90}, "unknown"),
    ("completed", {"startup": 210, "discovery": 51, "graph": 9, "complete": 499}, "exceeded"),
])
def test_RecordedFailureAndTimingRemainDistinct(tmp_path, capsys, outcome, durations, timing):
    """Retain the owner's recorded state without inferring completion or inventing timing."""

    document = _CreateRecording(tmp_path)
    document.update(outcome=outcome, durations_ms=durations)
    path, digest = _Save(tmp_path, document)
    assert Main(_Arguments(path, digest)) == 1, "The CLI allowed a failed or incomplete check."
    result = json.loads(capsys.readouterr().out)
    assert (result["custody"], result["recorded_outcome"], result["timing"]) == (
        "verified", outcome, timing,
    ), "Custody, declared outcome, and independently checked timings are distinct."
    assert result["budgets_ms"] == _BUDGETS and result["durations_ms"] == {
        key: durations.get(key) for key in _BUDGETS
    }, "Timing output must reveal compared values and retain missing measurements as null."


@pytest.mark.parametrize("changed", ["manifest", "earlier_asset", "directory"])
def test_FinalObservationRejectsSetChangesDuringLaterReads(tmp_path, monkeypatch, changed):
    """Recheck the early manifest, assets and directory after all selected reads."""

    path, digest = _Save(tmp_path, _CreateRecording(tmp_path))
    read = verifier.ReadArtifactFile

    def ReadAndChange(selected, name, *args, **kwargs):
        """Mutate one earlier observation after the last artifact has been read."""

        result = read(selected, name, *args, **kwargs)

        if name == "graph_after.bin":
            changedPath = {
                "manifest": path, "earlier_asset": tmp_path / "recording.bin",
                "directory": tmp_path,
            }[changed]
            original = changedPath.stat()
            os.utime(changedPath, ns=(original.st_atime_ns, original.st_mtime_ns + 2_000_000_000))

        return result

    monkeypatch.setattr(verifier, "ReadArtifactFile", ReadAndChange)
    result = _Verify(path, digest)
    assert result["custody"] == "invalid" and result["selection"] is None, (
        "A changed observed set must invalidate even an otherwise matching manifest and files."
    )


def test_IdenticalArtifactBytesAreAllowedOnlyInDistinctFiles(tmp_path):
    """Separate equal contents from filesystem aliases of the same selected object."""

    document = _CreateRecording(tmp_path)
    before = tmp_path / "graph_before.bin"
    after = tmp_path / "graph_after.bin"
    raw = before.read_bytes()
    after.write_bytes(raw)
    document["artifacts"]["graph_after"].update(
        sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw),
    )
    path, digest = _Save(tmp_path, document)

    assert _Verify(path, digest)["custody"] == "verified", (
        "Equal bytes in separate files are valid."
    )

    after.unlink()

    try:
        after.hardlink_to(before)

    except OSError:
        pytest.skip("Filesystem does not support hard links.")

    assert _Verify(path, digest)["custody"] == "invalid", "One linked file cannot fill both roles."


def test_MalformedPinnedManifestDoesNotAcquireArtifactClaims(tmp_path):
    """Refuse duplicate JSON fields even when the exact malformed bytes are pinned."""

    path = tmp_path / "recording.json"
    raw = b'{"schema_version":1,"schema_version":1}'
    path.write_bytes(raw)
    result = _Verify(path, hashlib.sha256(raw).hexdigest())
    assert result["custody"] == "invalid" and result["selection"] is None, (
        "Malformed pinned JSON must not establish an accepted selection."
    )
