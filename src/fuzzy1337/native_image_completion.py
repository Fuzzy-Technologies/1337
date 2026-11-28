# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Optional native image completion evidence and its read-only historical replay."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from fuzzy1337.adapters import EvidenceReference, SerializeContract
from fuzzy1337.adapters.trivy import ParseJson
from fuzzy1337.artifact_inputs import ArtifactFile, ArtifactManifest, ArtifactProfile, ArtifactRole
from fuzzy1337.evidence import EvidenceRecord, LocalEvidenceStore, RequireEvidenceDigest
from fuzzy1337.images import Digest, ImageIdentity, Record
from fuzzy1337.model import LocalModelStore, ModelState, Observation
from fuzzy1337.native_image_admission import NativeEvidenceStore, NativeImageReplay, VerifyRecords
from fuzzy1337.reporting import ReportSnapshot
from fuzzy1337.workspace import (
    LocalWorkspaceStore,
    RequireWorkspaceInteger,
    WorkspaceFields,
    WorkspaceState,
)

COMPLETION_ROLE = "native-image-scan-completion"
COMPLETION_MEDIA = "application/json"
MAX_COMPLETION_BYTES = 4 * 1024
NATIVE_JOB_PREFIX = "job:native-image-"


@dataclass(frozen=True, slots=True)
class NativeImageScanReplay:
    """Original completion pin and exact retained SCAN archive and report association."""

    workspace_revision: int
    model_revision: int
    snapshot_sha256: str
    job_reference: str
    native: NativeImageReplay
    archive_input: ArtifactFile
    image: ImageIdentity
    report_stdout: bytes

    def Statement(self) -> dict[str, object]:
        """Render only the bounded completion pin and original acquisition identities.

        Returns:
            Canonical schema-one statement with the identities selected for portable replay.
        """

        return {"schema_version": 1, "workspace_id": self.native.workspace_id,
            "workspace_revision": self.workspace_revision, "model_revision": self.model_revision,
            "snapshot_sha256": self.snapshot_sha256, "job_reference": self.job_reference,
            "scope_reference": self.native.provenance.scope_reference,
            "target_reference": self.native.provenance.target_reference,
            "image_config_id": self.image.digest, "archive_sha256": self.archive_input.sha256,
            "archive_size_bytes": self.archive_input.size_bytes,
            "operation_record_references": [record.evidence_id for record in self.native.records]}


class NativeCompletionEvidenceStore(LocalEvidenceStore):
    """Enforce the selected completion role's bounds before any eager evidence read."""

    def Read(self, reference: EvidenceReference) -> bytes:
        """Verify exact completion role, media, byte size and original content address.

        Args:
            reference: Exact original completion reference in the selected evidence store.

        Returns:
            Bounded bytes verified by the evidence owner.
        """

        if reference.role != COMPLETION_ROLE or reference.media_type != COMPLETION_MEDIA or (
            type(reference.size_bytes) is not int or not 0 <= reference.size_bytes
            <= MAX_COMPLETION_BYTES
        ):
            raise ValueError("native image completion evidence differs from its role budget")

        return super().Read(reference)


def ReadCompletedNativeSource(
    workspaceRoot: Path, workspace: WorkspaceState, model: ModelState,
    records: tuple[EvidenceRecord, ...],
) -> tuple[NativeImageReplay, ArtifactFile, ImageIdentity, bytes]:
    """Derive exact scope, archive and admitted config facts from the six original roles.

    The caller separately establishes terminal completion from its original job or its receipt.
    The replay owner checks historical path syntax using detached receipt data.

    Args:
        workspaceRoot: Current physical workspace root, including after relocation.
        workspace: Saved workspace owning the original acquisitions and artifact scope.
        model: Saved model retaining the admitted image and its original provenance.
        records: The original VERSION and SCAN role records in the completion receipt.

    Returns:
        Verified native replay, its exact archive input and config identity, and SCAN stdout.
    """

    if any(record.evidence_id not in workspace.evidence_record_references
           or record.reference not in workspace.evidence_references for record in records):
        raise ValueError("native image completion originals are absent from the saved workspace")

    native, version, scan = VerifyRecords(records, workspaceRoot)
    provenance = native.provenance

    if native.scan_refusal is not None or native.workspace_id != workspace.workspace_id or (
        native.workspace_id != model.workspace_id
        or provenance.scope_reference not in workspace.scope_references
    ):
        raise ValueError("native image completion requires accepted original same-scope captures")

    archive = scan.envelope["material_before"][0]
    archiveInput = ArtifactFile("image.tar", archive["size_bytes"], archive["sha256"])
    manifest = ArtifactManifest(ArtifactProfile.IMAGE, ArtifactRole.INPUT, (archiveInput,))

    if manifest.Target().Reference() != provenance.target_reference:
        raise ValueError("native image completion archive differs from its original INPUT target")

    wire = ParseJson(scan.outcome.stdout)
    image = ImageIdentity(Digest(Record(wire.get("Metadata")).get("ImageID")))
    versionWire = ParseJson(version.outcome.stdout, 16 * 1024)
    imageReference = image.Object(model.workspace_id).Reference()
    selected = next((item for item in model.objects if item.Reference() == imageReference), None)
    observed = Observation("image-inventory", imageReference, {
        "provider_version": versionWire["Version"],
        "database_updated_at": Record(versionWire["VulnerabilityDB"])["UpdatedAt"],
    }, provenance)

    if type(wire.get("SchemaVersion")) is not int or wire["SchemaVersion"] != 2 or (
        wire.get("ArtifactType") != "container_image"
        or selected is None or imageReference not in workspace.object_references
        or selected.attributes.get("digest_kind") != "config"
        or selected.attributes.get("asset_type") != "image"
        or selected.attributes.get("digest") != image.digest
        or provenance not in selected.provenance or observed not in model.observations
    ):
        raise ValueError("native image completion requires the original admitted config image")

    return native, archiveInput, image, scan.outcome.stdout


def VerifyNativeImageScanCompletion(
    workspaceRoot: Path, completionRecordReference: str,
) -> NativeImageScanReplay:
    """Reopen one selected native completion without historical paths or live authorization.

    The caller retains the precise completion ID returned by the issuing SDK. Content addressing
    checks that selection's integrity, without authenticating a publisher or granting authority.
    Compare the model hash at the original revision. A later revision still needs the same exact
    admitted config and acquisition facts in the selected workspace.

    Args:
        workspaceRoot: Current or relocated workspace owning the selected completion.
        completionRecordReference: Exact evidence ID returned by the original opted-in scan.

    Returns:
        Verified original native acquisition, archive, image and acknowledged model basis.

    Raises:
        ValueError: The receipt or saved owners conflict with the original accepted scan.
        EvidenceError: Selected original evidence is absent or corrupt.
        OSError: The owning workspace cannot be opened.
    """

    workspaceStore = LocalWorkspaceStore(workspaceRoot)
    workspace = workspaceStore.Open()
    modelStore = LocalModelStore(workspaceStore.root)
    model = modelStore.Open()
    evidenceRoot = workspaceStore.root / "evidence"
    store = NativeCompletionEvidenceStore(evidenceRoot)
    receipt = store.Get(completionRecordReference)
    raw = store.Read(receipt.reference)
    statement = WorkspaceFields(ParseJson(raw, MAX_COMPLETION_BYTES), {
        "schema_version", "workspace_id", "workspace_revision", "model_revision",
        "snapshot_sha256", "job_reference", "scope_reference", "target_reference",
        "image_config_id", "archive_sha256", "archive_size_bytes", "operation_record_references",
    }, "native image completion")
    revision = RequireWorkspaceInteger(statement["workspace_revision"], "workspace revision")
    modelRevision = RequireWorkspaceInteger(statement["model_revision"], "model revision")
    job = statement["job_reference"]
    scope = statement["scope_reference"]
    digest = statement["snapshot_sha256"]
    ids = statement["operation_record_references"]
    provenance = receipt.provenance

    if raw != SerializeContract(statement).encode("utf-8") or (
        type(statement["schema_version"]) is not int or statement["schema_version"] != 1
        or statement["workspace_id"] != workspace.workspace_id
        or not 1 <= revision <= workspace.revision or not 1 <= modelRevision <= model.revision
        or type(digest) is not str or type(job) is not str
        or re.fullmatch(NATIVE_JOB_PREFIX + r"[0-9a-f]{32}", job) is None
        or job not in workspace.job_references
        or type(scope) is not str or scope not in workspace.scope_references
        or provenance.workspace_id != workspace.workspace_id or provenance.scope_reference != scope
        or provenance.source_id != "native.trivy" or provenance.source_version != "1"
        or provenance.tool_version is not None or provenance.invocation_sha256 is not None
        or provenance.execution is not None or provenance.started_at != provenance.finished_at
        or type(ids) is not list or len(ids) != 6
        or any(type(item) is not str or item not in workspace.evidence_record_references
               for item in ids) or len(set(ids)) != len(ids)
    ):
        raise ValueError("native image completion receipt differs from its selected workspace")

    RequireEvidenceDigest(digest)
    originalStore = NativeEvidenceStore(evidenceRoot)
    records = tuple(originalStore.Get(identity) for identity in ids)
    native, archiveInput, image, report = ReadCompletedNativeSource(
        workspaceStore.root, workspace, model, records)
    replay = NativeImageScanReplay(revision, modelRevision, digest, job, native, archiveInput,
                                   image, report)

    if (
        raw != SerializeContract(replay.Statement()).encode("utf-8")
        or provenance.started_at < native.provenance.observed_at
        or (modelRevision == model.revision and digest != ReportSnapshot(model).SnapshotDigest())
        or workspaceStore.Open() != workspace or modelStore.Open() != model
    ):
        raise ValueError("native image completion receipt differs from its originals or basis")

    return replay
