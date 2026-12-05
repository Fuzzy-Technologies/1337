# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Exercise bounded firmware inventory admission, conflict and evidence behavior."""

import json
from dataclasses import replace

import pytest

from fuzzy1337.evidence import EvidenceIntegrityError, EvidenceNotFoundError, LocalEvidenceStore
from fuzzy1337.firmware_inventory import ImportFirmwareInventory
from fuzzy1337.model import LocalModelStore
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceConfiguration, WorkspaceConflictError


class ReinterpretedBytes(bytes):
    """Represent an input that could detach JSON decoding from actual evidence bytes."""


def InventorySource(**changes):
    """Return a fresh bounded synthetic inventory document with explicit claims."""

    return {
        "schema_version": 1,
        "workspace_id": "test-robotics",
        "scope_reference": "scope:synthetic",
        "source_id": "synthetic.firmware",
        "source_version": "1",
        "observed_at": "2026-01-01T10:00:00+02:00",
        "build_artifact": {"key": "image-build", "declared_sha256": "a" * 64},
        "firmware": {"key": "controller-v1", "version": "1.0", "declared_sha256": "b" * 64},
        "deployments": [{"compute_unit_key": "controller-a"}],
        **changes,
    }


def EncodeSource(**changes):
    """Encode a synthetic input without normalizing its ordering or whitespace."""

    return json.dumps(InventorySource(**changes), indent=2).encode() + b"\n"


@pytest.fixture(name="workspaceRoot")
def WorkspaceRoot(request):
    """Create a fresh canonical workspace for synthetic input only."""

    root = request.getfixturevalue("tmp_path") / "workbench"
    LocalWorkspaceStore(root).Create(WorkspaceConfiguration("Synthetic test"), "test-robotics")

    return root


@pytest.mark.parametrize(("payload", "diagnostic"), [
    ("{}", "1 to 65536 bytes"),
    (ReinterpretedBytes(b"{}"), "1 to 65536 bytes"),
    (b"", "1 to 65536 bytes"),
    (b" " * 65537, "1 to 65536 bytes"),
    (b"\xff", "valid bounded UTF-8 JSON"),
    (b"{", "valid bounded UTF-8 JSON"),
    (b"[" * 10000 + b"]" * 10000, "valid bounded UTF-8 JSON"),
    (b'{"schema_version": 1, "schema_version": 1}', "duplicate workspace JSON key"),
    (b'{"schema_version": NaN}', "workspace JSON must not contain NaN"),
    (EncodeSource(extra="unrecognized"), "must contain exactly"),
    (EncodeSource(schema_version=True), "must be a non-negative integer"),
    (EncodeSource(schema_version=2), "unsupported firmware inventory schema"),
    (EncodeSource(build_artifact={"key": "image", "declared_sha256": "A" * 64}),
     "lowercase SHA-256 digest"),
    (EncodeSource(firmware={"key": "firmware", "declared_sha256": "a" * 64}),
     "must contain exactly"),
    (EncodeSource(source_version="x" * 161), "1 to 160 printable characters"),
    (EncodeSource(source_version=" 1"), "without padding"),
    (EncodeSource(source_version="\ud800"), "printable characters"),
    (EncodeSource(source_id="BAD"), "machine-readable identifier"),
    (EncodeSource(observed_at="2026-01-01T00:00:00"), "must include a UTC offset"),
    (EncodeSource(observed_at="0001-01-01T00:00:00+01:00"), "supported UTC range"),
    (EncodeSource(deployments={}), "array of 1 to 32 declarations"),
    (EncodeSource(deployments=[]), "array of 1 to 32 declarations"),
    (EncodeSource(deployments=[{"compute_unit_key": f"unit-{index}"} for index in range(33)]),
     "array of 1 to 32 declarations"),
    (EncodeSource(deployments=[{"compute_unit_key": "unit"}, {"compute_unit_key": "unit"}]),
     "unique compute units"),
    (EncodeSource(deployments=[{"compute_unit_key": "unit", "endpoint": "unused"}]),
     "must contain exactly"),
    (EncodeSource(deployments=[{"compute_unit_key": "unit"}, {"compute_unit_key": ""}]),
     "non-empty single-line text"),
    (EncodeSource(workspace_id="another-workspace"), "belongs to another workspace"),
])
def test_RejectsMalformedOrForeignSourceBeforeAnyWrites(workspaceRoot, payload, diagnostic):
    """Fail whole-document admission before publishing evidence or initializing a model."""

    with pytest.raises(ValueError, match=diagnostic):
        ImportFirmwareInventory(workspaceRoot, payload)

    assert not list((workspaceRoot / "evidence").iterdir()), "Rejected input published evidence"
    assert not (workspaceRoot / "state" / "model").exists(), "Rejected input initialized a model"


@pytest.mark.parametrize(("changes", "diagnostic"), [
    ({"build_artifact": {"key": "image-build", "declared_sha256": "c" * 64}}, "declared_sha256"),
    ({"build_artifact": {"key": "different-build", "declared_sha256": "a" * 64}},
     "build_artifact_reference"),
    ({"firmware": {"key": "controller-v1", "version": "2.0", "declared_sha256": "b" * 64}},
     "version"),
    ({"firmware": {"key": "controller-v1", "version": "1.0", "declared_sha256": "d" * 64}},
     "declared_sha256"),
])
def test_RejectsLaterConflictingDeclaration(workspaceRoot, changes, diagnostic):
    """Keep the original revision and evidence when a later claimed fact contradicts it."""

    receipt = ImportFirmwareInventory(workspaceRoot, EncodeSource())
    store = LocalModelStore(workspaceRoot)
    before = store.Open()

    with pytest.raises(ValueError, match=f"conflicting firmware inventory field {diagnostic}"):
        ImportFirmwareInventory(workspaceRoot, EncodeSource(**changes))

    assert store.Open() == before, "Conflicting facts modified the saved model"
    manifests = list((workspaceRoot / "evidence" / "records").glob("*.json"))
    assert {path.stem for path in manifests} == {receipt.evidence.evidence_id[7:]}, (
        "Conflicting facts published additional evidence"
    )


def test_RejectsOccupiedRoleWithMissingMarker(workspaceRoot):
    """Refuse to repurpose an occupied canonical compute identity without matching role markers."""

    receipt = ImportFirmwareInventory(workspaceRoot, EncodeSource())
    store = LocalModelStore(workspaceRoot)
    before = store.Open()
    compute = next(item for item in before.objects
                   if item.Reference() == receipt.computeUnitReferences[0])
    occupants = tuple(replace(item, attributes={"label": "Other owner"}) if item == compute
                      else item for item in before.objects)
    occupied = store.Save(replace(before, revision=before.revision + 1, objects=occupants),
                          expected_revision=before.revision)

    with pytest.raises(ValueError, match="conflicting firmware inventory field domain_profile"):
        ImportFirmwareInventory(workspaceRoot, EncodeSource())

    assert store.Open() == occupied, "Existing occupant was repurposed"


@pytest.mark.parametrize("attributes", ({}, {"relationship": "alternate-build"}))
def test_RejectsConflictingBuildRelationship(workspaceRoot, attributes):
    """Require an occupied build relationship to carry the importer's exact semantic marker."""

    source = EncodeSource()
    receipt = ImportFirmwareInventory(workspaceRoot, source)
    store = LocalModelStore(workspaceRoot)
    before = store.Open()
    relations = tuple(replace(item, attributes=attributes)
                      if item.Reference() == receipt.buildRelationReference else item
                      for item in before.relations)
    other = replace(before, revision=before.revision + 1, relations=relations)
    occupied = store.Save(other, expected_revision=before.revision)
    records = workspaceRoot / "evidence" / "records"
    originalManifests = tuple(records.iterdir())

    with pytest.raises(ValueError, match="conflicting firmware inventory field relationship"):
        ImportFirmwareInventory(workspaceRoot, EncodeSource(source_version="2"))

    assert store.Open() == occupied, "Conflicting relationship was overwritten"
    assert tuple(records.iterdir()) == originalManifests, "Conflicting edge published new evidence"


def test_CompatibleRecordsExtendAttributionWithoutUndeploying(workspaceRoot):
    """Keep prior relationships and treat a distinct source observation as new evidence."""

    original = ImportFirmwareInventory(workspaceRoot, EncodeSource())
    updated = ImportFirmwareInventory(workspaceRoot, EncodeSource(
        source_id="synthetic.second-source",
        observed_at="2026-01-03T08:00:00Z",
        deployments=[{"compute_unit_key": "controller-b"}],
    ))
    state = LocalModelStore(workspaceRoot).Open()
    firmware = next(item for item in state.objects if item.Reference() == updated.firmwareReference)

    assert updated.modelRevision == original.modelRevision + 1, "New record was dropped"
    assert updated.buildArtifactReference == original.buildArtifactReference, (
        "Build identity changed"
    )
    assert updated.firmwareReference == original.firmwareReference, "Firmware identity changed"
    assert set(original.deploymentReferences + updated.deploymentReferences) < {
        item.Reference() for item in state.relations
    }, "Omission from a later declaration removed a previous edge"
    assert {item.source_id for item in firmware.provenance} == {
        "synthetic.firmware", "synthetic.second-source",
    }, "Original or additional attribution disappeared"
    assert firmware.provenance[0].observed_at.endswith("+00:00"), "Time was not stored in UTC"


def test_RecordedSourceWithMissingManifestCannotBeRepairedByReplay(workspaceRoot):
    """Refuse to manufacture an original manifest after a model fact references it."""

    source = EncodeSource()
    receipt = ImportFirmwareInventory(workspaceRoot, source)
    store = LocalModelStore(workspaceRoot)
    before = store.Open()
    manifest = workspaceRoot / "evidence" / "records" / f"{receipt.evidence.evidence_id[7:]}.json"
    manifest.unlink()

    with pytest.raises(EvidenceNotFoundError, match="manifest is missing"):
        ImportFirmwareInventory(workspaceRoot, source)

    assert not manifest.exists(), "Replay manufactured the missing manifest"
    assert store.Open() == before, "Failed custody check changed the shared model"


def test_VerificationPrecedesAnyModelWrite(workspaceRoot, monkeypatch):
    """Refuse a mismatched verified receipt at the cross-store attribution boundary."""

    readManifest = LocalEvidenceStore.Get

    def ReadDifferentManifest(store, evidenceId):
        """Simulate a store returning an inconsistent record despite successful verification."""

        record = readManifest(store, evidenceId)
        context = replace(record.provenance, source_version="inconsistent")

        return replace(record, provenance=context)

    monkeypatch.setattr(LocalEvidenceStore, "Get", ReadDifferentManifest)

    with pytest.raises(EvidenceIntegrityError, match="differs from its plan"):
        ImportFirmwareInventory(workspaceRoot, EncodeSource())

    assert not (workspaceRoot / "state" / "model").exists(), "Unverified evidence reached the model"


def test_RevisionConflictLeavesReusableEvidence(workspaceRoot, monkeypatch):
    """Retry a failed model CAS against retained immutable raw evidence."""

    store = LocalModelStore(workspaceRoot)
    before = store.Create()

    def ConcurrentSave(store, state, **options):
        """Simulate the canonical model owner reporting a failed compare-and-swap."""

        raise WorkspaceConflictError("stale import revision")

    source = EncodeSource()

    with monkeypatch.context() as patches:
        patches.setattr(LocalModelStore, "Save", ConcurrentSave)

        with pytest.raises(WorkspaceConflictError, match="stale import revision"):
            ImportFirmwareInventory(workspaceRoot, source)

    assert store.Open() == before, "CAS failure published a partial model"
    manifests = tuple((workspaceRoot / "evidence" / "records").glob("*.json"))
    assert len(manifests) == 1, "CAS failure did not leave exactly one reusable original"
    receipt = ImportFirmwareInventory(workspaceRoot, source)
    assert receipt.evidence.evidence_id == f"sha256:{manifests[0].stem}", (
        "Retry replaced the original"
    )
    assert ImportFirmwareInventory(workspaceRoot, source) == receipt, "Exact replay changed receipt"


def test_IncompleteModelNamespaceFailsWithoutPublishingEvidence(workspaceRoot):
    """Refuse to overwrite an incomplete model namespace during import."""

    (workspaceRoot / "state" / "model").mkdir()

    with pytest.raises(FileNotFoundError):
        ImportFirmwareInventory(workspaceRoot, EncodeSource())

    assert not list((workspaceRoot / "evidence").iterdir()), (
        "Missing model state published evidence"
    )
