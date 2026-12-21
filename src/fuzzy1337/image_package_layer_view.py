# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Internal read-only package and file attribution across two original image completions."""

from __future__ import annotations

from pathlib import Path

from fuzzy1337.adapters.trivy import ParseJson
from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.image_layer_archive import ImageFilePath, VerifiedImageLayers, VerifyImageLayers
from fuzzy1337.images import (
    Digest,
    ImageIdentity,
    Items,
    PackageFields,
    PackageRecord,
    Record,
    Text,
)
from fuzzy1337.local_image_workflow import VerifyLocalImageExportCompletion
from fuzzy1337.model import CanonicalModelJson, LocalModelStore, ModelState, RelationKind
from fuzzy1337.native_image_completion import NativeImageScanReplay, VerifyNativeImageScanCompletion
from fuzzy1337.reporting import ReportSnapshot
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceState

MAX_IMAGE_PACKAGE_OCCURRENCES = 4096
MAX_IMAGE_PACKAGE_LAYER_VIEW_BYTES = 1024 * 1024

__all__ = ["ViewRetainedImagePackages"]


def FileAttribution(package: dict[str, object], layers: VerifiedImageLayers) -> dict[str, object]:
    """Resolve a supported original FilePath without exposing it in the view.

    Args:
        package: One original package occurrence with an optional source path.
        layers: Verified image namespace with ordinary file suppliers.

    Returns:
        Supplier coordinates or a fixed reason why the source path has no attribution.
    """

    reason = "source-path-absent"

    if "FilePath" in package:
        try:
            path = ImageFilePath(package["FilePath"])

        except ValueError:
            reason = "unsupported-path"

        else:
            supplier = layers.files.get(path)

            if supplier is not None:
                return {"status": "verified", "reason": None, "supplier": {
                    "layer_ordinal": supplier.layerOrdinal, "diff_id": supplier.diffId,
                    "member_index": supplier.memberIndex,
                }}

            reason = "file-not-visible"

    return {"status": "unknown", "reason": reason, "supplier": None}


def PackageAttribution(package: dict[str, object], ordinals: dict[str, list[int]],
                       file: dict[str, object]) -> dict[str, object]:
    """Require a unique original DiffID and agreement with any supported original path.

    Args:
        package: One original package occurrence with optional layer claims.
        ordinals: Verified DiffID positions, including repeats.
        file: Separate archive supplier outcome for the occurrence's exact original path.

    Returns:
        Verified package layer coordinates or a fixed reason for unknown attribution.
    """

    unknown: dict[str, object] = {"status": "unknown", "layer": None}
    sourceLayer = package.get("Layer", {})

    if not isinstance(sourceLayer, dict):
        return {**unknown, "reason": "unsupported-source-diff-id"}

    if "DiffID" not in sourceLayer:
        return {**unknown, "reason": "source-diff-id-absent"}

    try:
        diffId = Digest(sourceLayer["DiffID"])

    except ValueError:
        return {**unknown, "reason": "unsupported-source-diff-id"}

    matches = ordinals.get(diffId)

    if matches is None:
        return {**unknown, "reason": "diff-id-not-in-image"}

    if len(matches) != 1:
        return {**unknown, "reason": "diff-id-ambiguous"}

    if file["reason"] == "file-not-visible":
        return {**unknown, "reason": "file-layer-unknown"}

    ordinal = matches[0]
    supplier = file["supplier"]

    if isinstance(supplier, dict) and supplier["layer_ordinal"] != ordinal:
        return {**unknown, "reason": "file-layer-disagreement"}

    return {"status": "verified", "reason": None, "layer": {
        "layer_ordinal": ordinal, "diff_id": diffId,
    }}


def PackageOccurrences(workspace: WorkspaceState, model: ModelState, imageReference: str,
                       scan: NativeImageScanReplay,
                       layers: VerifiedImageLayers) -> list[dict[str, object]]:
    """Bind original report coordinates to exact retained canonical package membership.

    Args:
        workspace: Frozen saved owner of the original acquisitions and package references.
        model: Frozen saved basis retaining the original image and package provenance.
        imageReference: Canonical reference of the explicitly selected config image.
        scan: Verified original native completion with the admitted report and provenance.
        layers: Verified ordered DiffIDs and visible ordinary file suppliers.

    Returns:
        Bounded original occurrence rows in report order, including repeated package identities.

    Raises:
        ValueError: Original ordered DiffIDs, canonical membership or occurrence bounds differ.
    """

    payload = ParseJson(scan.report_stdout)
    metadata = Record(payload["Metadata"])

    if "DiffIDs" in metadata and tuple(Digest(item) for item in Items(metadata["DiffIDs"])) != (
        layers.diffIds
    ):
        raise ValueError("native image report DiffIDs differ from the verified image layer order")

    osFields = Record(metadata.get("OS", {}))
    provenance = scan.native.provenance
    objects = {item.Reference(): item for item in model.objects if provenance in item.provenance}
    workspaceObjects = set(workspace.object_references)
    membership = {relation.target_reference: relation.Reference() for relation in model.relations
        if relation.kind is RelationKind.CONTAINS and relation.source_reference == imageReference
        and provenance in relation.provenance}
    ordinals: dict[str, list[int]] = {}

    for ordinal, diffId in enumerate(layers.diffIds):
        ordinals.setdefault(diffId, []).append(ordinal)

    occurrences: list[dict[str, object]] = []

    for resultIndex, entry in enumerate(Items(payload.get("Results", []))):
        result = Record(entry)
        ecosystem = Text(result.get("Type"))
        nativePackages = result.get("Packages")
        packages = Items([] if nativePackages is None else nativePackages)

        if len(occurrences) + len(packages) > MAX_IMAGE_PACKAGE_OCCURRENCES:
            raise ValueError("image package layer view exceeds its original occurrence quota")

        for packageIndex, value in enumerate(packages):
            package = Record(value)
            identity = PackageRecord(package, ecosystem, osFields)
            reference = identity.Object(model.workspace_id).Reference()
            admitted = objects.get(reference)
            relation = membership.get(reference)

            if admitted is None or relation is None or reference not in workspaceObjects or any(
                admitted.attributes.get(key) != expected
                for key, expected in PackageFields(identity).items()
            ):
                raise ValueError("native image package occurrence lacks exact saved membership")

            file = FileAttribution(package, layers)
            occurrences.append({"result_index": resultIndex, "package_index": packageIndex,
                "package_reference": reference, "containment_relation_reference": relation,
                "file": file, "package": PackageAttribution(package, ordinals, file)})

    return occurrences


def ViewRetainedImagePackages(workspaceRoot: Path, exportCompletionRecordReference: str,
                              scanCompletionRecordReference: str,
                              image: ImageIdentity) -> dict[str, object]:
    """Verify both original completions and project one config image's package occurrences.

    Args:
        workspaceRoot: Existing or relocated workspace owning both selected completions.
        exportCompletionRecordReference: Exact successful Docker-save completion evidence ID.
        scanCompletionRecordReference: Exact admitted native Trivy completion evidence ID.
        image: Explicit config identity that independently selects both originals.

    Returns:
        The saved workspace/model basis, original evidence identities, ordered DiffIDs, and
        separate file and package outcomes at original zero-based result and package indices.
        A verified file carries its original layer and tar member coordinates. Unknown outcomes
        carry fixed reasons. The projection is Internal and performs no writes or execution.

    Raises:
        ValueError: Selected identities, originals, membership, layer structure or quotas fail,
            or the saved workspace or model changed during verification.
        EvidenceError: Required selected evidence is absent or corrupt.
        OSError: Owning workspace state cannot be opened.
    """

    if type(image) is not ImageIdentity or image.digest_kind != "config":
        raise ValueError("image package layer view requires an exact selected config image")

    workspaceStore = LocalWorkspaceStore(workspaceRoot)
    workspace = workspaceStore.Open()
    modelStore = LocalModelStore(workspaceStore.root)
    model = modelStore.Open()
    export = VerifyLocalImageExportCompletion(workspaceStore.root, exportCompletionRecordReference)
    scan = VerifyNativeImageScanCompletion(workspaceStore.root, scanCompletionRecordReference)

    if image != scan.image or image.digest != export.pin.image_config_id or (
        export.pin.archive_sha256 != scan.archive_input.sha256
        or export.pin.size_bytes != scan.archive_input.size_bytes
    ):
        raise ValueError("selected image completions differ in original config or archive identity")

    layers = VerifyImageLayers(export.archive_stdout, export.pin)
    imageReference = image.Object(model.workspace_id).Reference()
    occurrences = PackageOccurrences(workspace, model, imageReference, scan, layers)
    stdout = next(record for record in scan.native.records if record.reference.role == "stdout")
    output: dict[str, object] = {
        "schema_version": 1,
        "workspace_id": workspace.workspace_id,
        "workspace_revision": workspace.revision,
        "model_revision": model.revision,
        "snapshot_sha256": ReportSnapshot(model).SnapshotDigest(),
        "image_reference": imageReference,
        "image_config_id": image.digest,
        "archive_sha256": export.pin.archive_sha256,
        "archive_size_bytes": export.pin.size_bytes,
        "export_completion_record_reference": exportCompletionRecordReference,
        "scan_completion_record_reference": scanCompletionRecordReference,
        "export_record_references": [record.evidence_id for record in export.operation_records],
        "scan_record_references": [record.evidence_id for record in scan.native.records],
        "report_record_reference": stdout.evidence_id,
        "report_sha256": stdout.reference.sha256,
        "layers": [{"ordinal": ordinal, "diff_id": diffId}
                   for ordinal, diffId in enumerate(layers.diffIds)],
        "packages": occurrences,
    }

    if len(CanonicalModelJson(output)) > MAX_IMAGE_PACKAGE_LAYER_VIEW_BYTES:
        raise ValueError("image package layer view exceeds its bounded result size")

    if workspaceStore.Open() != workspace or modelStore.Open() != model:
        raise ValueError("image package layer view saved basis changed during verification")

    evidence = LocalEvidenceStore(workspaceStore.root / "evidence")

    for record in (*export.operation_records, *scan.native.records):
        if evidence.ReadManifest(record.evidence_id) != record:
            raise ValueError("image package layer view original manifest changed")

    evidence.ReadManifest(exportCompletionRecordReference)
    evidence.ReadManifest(scanCompletionRecordReference)

    return output
