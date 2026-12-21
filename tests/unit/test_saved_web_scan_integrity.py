# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify exact redacted saved scan admission and one-snapshot offline persistence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from fuzzy1337 import web_saved_scan_report
from fuzzy1337.demo import DemoFailure
from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.model import CanonicalModelJson, LocalModelStore
from fuzzy1337.response_commands import ReviewResponseObservationBytes
from fuzzy1337.saved_web_demo_inputs import SavedWebDemoInputs
from fuzzy1337.web_saved_overview import BuildSavedWebOverview
from fuzzy1337.web_saved_scan import BuildSavedWebScan
from fuzzy1337.web_saved_scan_model import (
    PersistSavedWebScan,
    ProjectSavedWebScan,
    SavedWebScanEvidence,
)
from fuzzy1337.web_saved_scan_report import PublishSavedWebScanReports, ReopenSavedWebScan
from fuzzy1337.workspace import LocalWorkspaceStore

_UNDECLARED = "synthetic-unsupported-marker"
_V040_REDUCED_SHA256 = "b3a884dff3c94dd5b20ed62ea0e773d8cba1212899010112435d4ea054a44b36"


def PartialReducedScan():
    """Provide an independent historical schema-one shape with separately observed facts."""

    return {
        "schema_version": 1, "profile": "saved-http-posture.v1", "source_kind": "operator-supplied",
        "inputs": [
            {"position": 1, "profile": "session", "input_sha256": "a" * 64, "status": "unknown",
             "observations": {"missing-secure": 1, "http-document": 1}},
            {"position": 2, "profile": "cache", "input_sha256": "b" * 64, "status": "unknown",
             "observations": {"sensitive-cache-missing-no-store": 1}},
        ],
        "counts": {"assessed": 0, "unknown": 2, "observations": 3},
    }


def ByteSnapshot(root):
    """Read the exact local owner bytes to detect partial writes during a refused reopen."""

    return {path.relative_to(root): path.read_bytes()
            for path in root.rglob("*") if path.is_file()}


@pytest.mark.parametrize("route,value", [
    ((_UNDECLARED,), _UNDECLARED),
    (("inputs", 0, _UNDECLARED), _UNDECLARED),
    (("counts", _UNDECLARED), _UNDECLARED),
    (("counts", "observations"), False),
    (("counts", "observations"), 2),
    (("counts",), []),
    (("schema_version",), True),
    (("schema_version",), 2),
    (("source_kind",), _UNDECLARED),
    (("profile",), _UNDECLARED),
    (("inputs",), []),
    (("inputs",), [None] * 17),
    (("inputs", 0), None),
    (("inputs", 0, "position"), True),
    (("inputs", 0, "position"), 2),
    (("inputs", 0, "profile"), _UNDECLARED),
    (("inputs", 0, "status"), _UNDECLARED),
    (("inputs", 0, "input_sha256"), "A" * 64),
    (("inputs", 0, "input_sha256"), "b" * 64),
    (("inputs", 0, "observations"), []),
    (("inputs", 0, "observations", "missing-secure"), True),
    (("inputs", 0, "observations", "missing-secure"), 0),
    (("inputs", 0, "observations", "missing-secure"), 129),
    (("inputs", 0, "observations", "http-document"), 8193),
    (("inputs", 1, "observations", "sensitive-cache-missing-no-store"), 2),
    (("inputs", 1, "observations", "missing-secure"), 1),
    (("inputs", 1, "observations", _UNDECLARED), _UNDECLARED),
])
def test_DirectPersistenceRejectsInvalidReducedScanBeforeAnyStoreCreation(tmp_path, route, value):
    """Invalid caller-owned data cannot be silently ignored, serialized or written."""

    scan = PartialReducedScan()
    parent = scan

    for key in route[:-1]:
        parent = parent[key]

    parent[route[-1]] = value
    workspace = tmp_path / "workspace"

    with pytest.raises(ValueError, match=r"^saved web scan requires a complete redacted result$"):
        PersistSavedWebScan(workspace, scan)

    assert not list(tmp_path.iterdir()), (
        "Input refusal must create neither model nor evidence files"
    )


def test_MissingReducedFieldsRefuseRatherThanAssumeZeroOrNoObservations(tmp_path):
    """Missing count or source observations are not equivalent to explicit empty information."""

    for field in ("observations", "status"):
        scan = PartialReducedScan()
        del scan["inputs"][0][field]

        with pytest.raises(ValueError, match="complete redacted result"):
            PersistSavedWebScan(tmp_path / "uncreated", scan)

    assert not list(tmp_path.iterdir()), "Incomplete rows must refuse without creating owner state"


def test_RedirectRowCannotCarryTwoIndependentClassifications(tmp_path):
    """A producer emits at most one observation from the single redirect classification."""

    scan = PartialReducedScan()
    scan["inputs"][0].update(profile="redirect", observations={
        "https-downgrade": 1, "missing-redirect-location": 1,
    })

    with pytest.raises(ValueError, match="complete redacted result"):
        PersistSavedWebScan(tmp_path / "workspace", scan)

    assert not list(tmp_path.iterdir()), "Impossible redirect outcomes must refuse before storage"


@pytest.mark.parametrize("status,observations", [
    ("unknown", ["sensitive-cache-missing-no-store"]),
    ("assessed", ["sensitive-cache-explicit-shared"]),
])
def test_FreshCacheReviewCannotIntroduceUnsupportedObservations(status, observations):
    """Reject cache facts the current pure interpreter cannot produce."""

    review = {"schema_version": 1, "state": "completed", "review": "cache",
              "source_kind": "operator-supplied", "input_sha256": "a" * 64,
              "result": {"status": status, "observations": observations}}

    with pytest.raises(ValueError, match="requires valid reviews"):
        BuildSavedWebScan((review,))


def test_StandaloneSharedCacheObservationCannotPersist(tmp_path):
    """Require the missing no-store observation whenever shared policy is observed."""

    scan = PartialReducedScan()
    scan["inputs"][1].update(status="assessed", observations={"sensitive-cache-explicit-shared": 1})
    scan["counts"].update(assessed=1, unknown=1)

    with pytest.raises(ValueError, match="complete redacted result"):
        PersistSavedWebScan(tmp_path / "workspace", scan)

    assert not list(tmp_path.iterdir()), "Unsupported cache evidence must refuse before storage"


def test_PersistenceUsesEncodedSnapshotWhenCallerChangesNestedRowsDuringStorage(
    tmp_path, monkeypatch,
):
    """The presence of mutable SDK caller state does not split model and evidence truth."""

    original = PartialReducedScan()
    supplied = PartialReducedScan()
    originalCreate = LocalWorkspaceStore.Create

    def CreateAfterCallerChange(self, *args, **kwargs):
        """Mutate the caller's dict after admission while creating the real workspace."""

        supplied["inputs"][0][_UNDECLARED] = _UNDECLARED
        supplied["inputs"][0]["observations"]["missing-secure"] = 17
        supplied["counts"]["observations"] = 20

        return originalCreate(self, *args, **kwargs)

    monkeypatch.setattr(LocalWorkspaceStore, "Create", CreateAfterCallerChange)
    workspace = tmp_path / "workspace"
    receipt = PersistSavedWebScan(workspace, supplied)
    store = LocalEvidenceStore(workspace / "evidence")
    record = store.Get(receipt["evidence_record_id"])
    expected = json.dumps(original, ensure_ascii=True, sort_keys=True,
                          separators=(",", ":")).encode("ascii")
    assert store.Read(record.reference) == expected, (
        "The original reduction must retain the previous canonical encoding"
    )
    saved = LocalModelStore(workspace).Open()
    assert _UNDECLARED.encode() not in CanonicalModelJson(saved.ToDict()), (
        "Caller fields introduced after admission must not enter the model"
    )
    reopened = ReopenSavedWebScan(workspace, original, receipt)
    assert reopened.report.state == saved and receipt["finding_count"] == 3, (
        "All independently observed facts on unknown rows must correspond to exact saved evidence"
    )

    with pytest.raises(ValueError, match="complete redacted result"):
        ProjectSavedWebScan(supplied, record)


def test_OfflineProjectionAndReplayRefuseUndeclaredFieldsWithoutPublishing(tmp_path):
    """An invalid reduction cannot enter a read-only reopen or its overview projection."""

    root = tmp_path / "scan"
    root.mkdir()
    workspace = root / "workspace"
    scan = PartialReducedScan()
    receipt = PersistSavedWebScan(workspace, scan)
    scan["inputs"][0][_UNDECLARED] = _UNDECLARED
    saved = ByteSnapshot(root)

    with pytest.raises(DemoFailure, match="reopen"):
        ReopenSavedWebScan(workspace, scan, receipt)

    with pytest.raises(DemoFailure, match="reopen"):
        PublishSavedWebScanReports(root, workspace, scan, receipt)

    with pytest.raises(ValueError, match="verified scan and matching receipt"):
        BuildSavedWebOverview(scan, receipt)

    assert ByteSnapshot(root) == saved and not (root / "reports").exists(), (
        "Refused offline consumers must neither modify the saved model nor publish output"
    )


def test_ReportPublicationUsesTheSameVerifiedScanAfterCallerMutation(tmp_path, monkeypatch):
    """The offline report and summary both use the previously verified snapshot."""

    root = tmp_path / "scan"
    root.mkdir()
    workspace = root / "workspace"
    scan = PartialReducedScan()
    receipt = PersistSavedWebScan(workspace, scan)
    originalReopen = web_saved_scan_report.ReopenSavedWebScan

    def ReopenThenChangeCaller(*args, **kwargs):
        """Reopen through the owning interface before mutating only the caller's dict."""

        result = originalReopen(*args, **kwargs)
        scan["inputs"][0]["observations"]["missing-secure"] = 17
        scan["counts"]["observations"] = 20
        scan[_UNDECLARED] = _UNDECLARED

        return result

    monkeypatch.setattr(web_saved_scan_report, "ReopenSavedWebScan", ReopenThenChangeCaller)
    outcome = PublishSavedWebScanReports(root, workspace, scan, receipt)
    summary = json.loads((root / Path(outcome["scan_summary"])).read_bytes())
    assert summary == PartialReducedScan(), "Publication must use only the verified prior snapshot"


def test_BundledProducerPreservesExactOriginalV040ReducedEvidence():
    """The current writer reproduces the original retained evidence from a released v0.4.0 run."""

    reviews = tuple(ReviewResponseObservationBytes(raw) for raw in SavedWebDemoInputs())
    payload = SavedWebScanEvidence(BuildSavedWebScan(reviews))
    assert hashlib.sha256(payload).hexdigest() == _V040_REDUCED_SHA256, (
        "Valid legacy policy rows must retain their exact prior evidence SHA-256"
    )
