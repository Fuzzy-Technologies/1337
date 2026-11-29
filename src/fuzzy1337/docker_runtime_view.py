# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Internal read-only Docker inspect occurrences bound to one retained image scan."""

from __future__ import annotations

from itertools import chain
from pathlib import Path

from fuzzy1337.docker_inventory import ContainerFacts, Decode, DockerInventoryLimits, InventoryBatch
from fuzzy1337.evidence import EvidenceRecord
from fuzzy1337.images import ImageIdentity
from fuzzy1337.model import (
    CanonicalModelJson,
    LocalModelStore,
    ModelProvenance,
    ModelState,
    Observation,
    RelationKind,
)
from fuzzy1337.native_image_completion import VerifyNativeImageScanCompletion
from fuzzy1337.reporting import ReportSnapshot
from fuzzy1337.runtime_commands import (
    RequireRuntimeAnchor,
    RuntimeEvidenceStore,
    RuntimeFailure,
    RuntimeProfile,
    SourceFact,
)
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceState

_MAX_RESULT_BYTES = 32 * 1024
_PROFILE = "docker-inspect"
_CONTAINER_MEMBERSHIP = ("asset_type", "provider", "container_id", "host_reference",
                         "image_reference")
_REPORTED_STATE = ("reported_running", "reported_status", "reported_health")

__all__ = ["ViewRetainedDockerImageUse"]


def ReadSelectedInspect(store: RuntimeEvidenceStore, workspace: WorkspaceState, model: ModelState,
                        selected: str) -> tuple[EvidenceRecord, Observation, bytes]:
    """Read only the selected acknowledged source and require exact original custody.

    Args:
        store: Existing Docker profile evidence owner.
        workspace: Frozen saved owner of the selected raw manifest and reference.
        model: Frozen saved owner of the selected product source observation.
        selected: Explicit original raw manifest ID.

    Returns:
        Verified manifest, exact original source observation and bounded original bytes.
    """

    if type(selected) is not str or selected not in workspace.evidence_record_references:
        raise ValueError("selected Docker inspect manifest is absent from the saved workspace")

    facts = [item for item in model.observations if item.kind == "runtime-import-source"
             and item.attributes.get("evidence_id") == selected]

    if len(facts) != 1:
        raise ValueError("selected Docker inspect manifest requires one saved source observation")

    try:
        record = store.Manifest(selected)
        source = record.provenance
        reference = record.reference
        sourceId, _, _ = RuntimeProfile(_PROFILE)
        host = RequireRuntimeAnchor(model, _PROFILE, facts[0].subject_reference)
        provenance = ModelProvenance(sourceId, facts[0].provenance.run_reference,
            source.finished_at, source.scope_reference, host, source.tool_version, (reference,))
        fact = SourceFact(model, record, provenance, None, profile=_PROFILE)

        if source.workspace_id != workspace.workspace_id or (
            source.scope_reference not in workspace.scope_references
            or reference not in workspace.evidence_references
            or host not in workspace.object_references
        ):
            raise ValueError("selected Docker inspect source differs from its saved workspace")

        contexts = chain(
            (item.provenance for item in model.observations),
            (context for item in model.objects for context in item.provenance),
            (context for item in model.relations for context in item.provenance),
        )
        references = chain(workspace.evidence_references,
                           (item for context in contexts for item in context.evidence_references))

        if any(item != reference and (item.sha256 == reference.sha256
               or item.locator == reference.locator) for item in references):
            raise ValueError("selected Docker inspect raw reference has a saved alias")

        raw = store.Read(reference)

    except RuntimeFailure:
        raise ValueError("selected Docker inspect source differs from original custody") from None

    return record, fact, raw


def RetainedContainerOccurrences(
    raw: bytes, workspace: WorkspaceState, model: ModelState, provenance: ModelProvenance,
    image: ImageIdentity,
) -> list[dict[str, object]]:
    """Require source facts and current canonical membership for each original occurrence.

    Args:
        raw: Verified original Docker inspect bytes.
        workspace: Frozen workspace acknowledging the selected original and canonical references.
        model: Frozen model containing exact attributed facts and current memberships.
        provenance: Exact original import attribution verified against the selected manifest.
        image: Explicit config image proven by the original scan completion.

    Returns:
        Bounded occurrence rows in source order with only the source's reported state.
    """

    limits = DockerInventoryLimits()
    objects = {item.Reference(): item for item in model.objects}
    relations = {item.Reference(): item for item in model.relations}
    facts: dict[tuple[str, str], list[str]] = {}

    for item in model.observations:
        if item.provenance == provenance and item.kind in {
            "docker-inspect-fact", "docker-inspect-association",
        }:
            facts.setdefault((item.subject_reference, item.kind), []).append(item.Reference())

    workspaceObjects = set(workspace.object_references)
    rows: list[dict[str, object]] = []

    for sourceIndex, record in enumerate(Decode(raw, limits, sourceOrder=True)):
        if record.get("Image") != image.digest:
            continue

        batch = InventoryBatch(model, provenance)
        container = ContainerFacts(batch, record, provenance.target_reference, limits)
        containerReference = container.Reference()

        for reference, expectedObject in batch.objects.items():
            admittedObject = objects.get(reference)
            keys = _CONTAINER_MEMBERSHIP if reference == containerReference else (
                tuple(expectedObject.attributes)
            )

            if admittedObject is None or reference not in workspaceObjects or (
                provenance not in admittedObject.provenance
                or any(admittedObject.attributes.get(key) != expectedObject.attributes[key]
                       for key in keys)
            ):
                raise ValueError("Docker inspect occurrence lacks exact saved object membership")

        for reference, expectedRelation in batch.relations.items():
            admittedRelation = relations.get(reference)

            if admittedRelation is None or provenance not in admittedRelation.provenance or any(
                admittedRelation.attributes.get(key) != value
                for key, value in expectedRelation.attributes.items()
            ):
                raise ValueError("Docker inspect occurrence lacks exact saved relation membership")

        if any(facts.get((item.subject_reference, item.kind)) != [item.Reference()]
               for item in batch.observations):
            raise ValueError("Docker inspect occurrence lacks exact saved source observations")

        edgeReferences = {item.kind: reference for reference, item in batch.relations.items()}
        rows.append({
            "source_index": sourceIndex,
            "container_reference": containerReference,
            "host_containment_relation_reference": edgeReferences[RelationKind.CONTAINS],
            "image_use_relation_reference": edgeReferences[RelationKind.RELATED_TO],
            **{key: container.attributes[key] for key in _REPORTED_STATE},
        })

    if not rows:
        raise ValueError("selected Docker inspect original has no occurrence of the config image")

    return rows


def ViewRetainedDockerImageUse(workspaceRoot: Path, inspectRecordReference: str,
                              scanCompletionRecordReference: str,
                              image: ImageIdentity) -> dict[str, object]:
    """Project one acknowledged Docker inspect original against an exact native scan receipt.

    Args:
        workspaceRoot: Existing or relocated workspace owning the selected originals.
        inspectRecordReference: Exact original manifest acknowledged by the Docker runtime import.
        scanCompletionRecordReference: Exact successful native Trivy completion evidence ID.
        image: Explicit config image independently selected in the inspect and scan originals.

    Returns:
        Bounded Internal schema-one projection with saved owner pins and original array indices.
        Each occurrence carries only canonical references and its original reported state.

    Raises:
        ValueError: A selection, original, saved membership or final owner basis conflicts.
        EvidenceError: Selected original evidence failed its owning integrity checks.
        OSError: Selected original files or required owning state cannot be opened.
    """

    if type(image) is not ImageIdentity or (
        type(image.digest) is not str or type(image.digest_kind) is not str
        or image.digest_kind != "config"
    ):
        raise ValueError("Docker runtime view requires an exact selected config image")

    if type(scanCompletionRecordReference) is not str:
        raise ValueError("Docker runtime view requires an exact scan completion reference")

    workspaceStore = LocalWorkspaceStore(workspaceRoot)
    workspace = workspaceStore.Open()
    modelStore = LocalModelStore(workspaceStore.root)
    model = modelStore.Open()

    if workspace.workspace_id != model.workspace_id:
        raise ValueError("Docker runtime view owners belong to different workspaces")

    evidence = RuntimeEvidenceStore(workspaceStore.root / "evidence", profile=_PROFILE)
    record, fact, raw = ReadSelectedInspect(evidence, workspace, model, inspectRecordReference)
    scan = VerifyNativeImageScanCompletion(workspaceStore.root, scanCompletionRecordReference)

    if scan.image != image:
        raise ValueError("selected native image scan completion differs from the config image")

    rows = RetainedContainerOccurrences(raw, workspace, model, fact.provenance, image)
    result: dict[str, object] = {
        "schema_version": 1,
        "workspace_id": workspace.workspace_id,
        "workspace_revision": workspace.revision,
        "model_revision": model.revision,
        "snapshot_sha256": ReportSnapshot(model).SnapshotDigest(),
        "image_reference": image.Object(model.workspace_id).Reference(),
        "image_config_id": image.digest,
        "inspect_record_reference": record.evidence_id,
        "inspect_source_sha256": record.reference.sha256,
        "inspect_source_observation_reference": fact.Reference(),
        "inspect_host_reference": fact.subject_reference,
        "scan_completion_record_reference": scanCompletionRecordReference,
        "containers": rows,
    }

    if len(CanonicalModelJson(result)) > _MAX_RESULT_BYTES:
        raise ValueError("Docker runtime view exceeds its bounded result size")

    if workspaceStore.Open() != workspace or modelStore.Open() != model:
        raise ValueError("Docker runtime view saved basis changed during verification")

    return result
