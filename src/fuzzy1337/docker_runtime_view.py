# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Internal read-only views of acknowledged Docker inspect evidence."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Literal

from fuzzy1337.docker_inventory import (
    ContainerFacts,
    Decode,
    DockerInventoryLimits,
    InventoryBatch,
    Items,
    OptionalBool,
    OptionalFields,
    Text,
)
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
from fuzzy1337.runtime_commands import ReadAcknowledgedRuntimeSource, RuntimeEvidenceStore
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceState

_MAX_RESULT_BYTES = 32 * 1024
# Keep the selected count exact in JSON readers using IEEE 754 numbers.
_MAX_RESTART_COUNT = 2 ** 53 - 1
_PROFILE = "docker-inspect"
_CONTAINER_MEMBERSHIP = ("asset_type", "provider", "container_id", "host_reference",
                         "image_reference")
_REPORTED_STATE = ("reported_running", "reported_status", "reported_health")
_ISOLATION_OPTIONS = {
    "no-new-privileges": "no_new_privileges",
    "apparmor": "apparmor",
    "seccomp": "seccomp",
}
_PROFILE_MARKERS = {
    "apparmor": frozenset({"docker-default", "unconfined"}),
    "seccomp": frozenset({"builtin", "unconfined"}),
}
_TRUE_VALUES = frozenset({"1", "t", "T", "TRUE", "true", "True"})
_FALSE_VALUES = frozenset({"0", "f", "F", "FALSE", "false", "False"})

__all__ = ["ViewRetainedDockerImageUse", "ViewRetainedDockerIsolation"]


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

    return ReadAcknowledgedRuntimeSource(store, workspace, model, selected)


def RetainedContainerRows(
    records: Iterable[tuple[int, dict[str, object]]], workspace: WorkspaceState, model: ModelState,
    provenance: ModelProvenance, limits: DockerInventoryLimits,
) -> list[dict[str, object]]:
    """Verify current canonical membership and original observations of selected containers.

    Args:
        records: Selected bounded original entries with their exact array indices.
        workspace: Frozen workspace acknowledging the selected original and canonical references.
        model: Frozen model containing exact attributed facts and current memberships.
        provenance: Exact original import attribution verified against the selected manifest.
        limits: Existing Docker import bounds applied to the selected source.

    Returns:
        Bounded occurrence rows in source order with only the source's reported state.
    """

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

    for sourceIndex, record in records:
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

    return rows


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
    records = ((index, item) for index, item in enumerate(Decode(raw, limits, sourceOrder=True))
               if item.get("Image") == image.digest)
    rows = RetainedContainerRows(records, workspace, model, provenance, limits)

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

    if (
        workspaceStore.Open() != workspace or modelStore.Open() != model
        or evidence.ReadManifest(record.evidence_id) != record
        or any(evidence.ReadManifest(original.evidence_id) != original
               for original in scan.native.records)
    ):
        raise ValueError("Docker runtime view saved basis changed during verification")

    evidence.ReadManifest(scanCompletionRecordReference)

    return result


def SecurityOptionValue(name: str, separator: str, value: str) -> str | bool:
    """Reduce a recognized container option to a selected bounded declaration.

    Args:
        name: Fixed Docker security option selected by this view.
        separator: Actual value delimiter, or empty for a bare flag.
        value: Source value, retained only as a boolean or fixed category.

    Returns:
        The requested flag or profile category.
    """

    if name == "no-new-privileges" and not separator:
        return True

    if not value.strip():
        raise ValueError("Docker isolation option requires a declared value")

    if name == "no-new-privileges":
        if value not in _TRUE_VALUES and value not in _FALSE_VALUES:
            raise ValueError("Docker no-new-privileges declaration must be boolean")

        return value in _TRUE_VALUES

    return value if value in _PROFILE_MARKERS[name] else "custom"


def IsolationDeclarations(record: dict[str, object]) -> dict[str, object]:
    """Project exact original isolation option positions without exposing arbitrary values.

    Args:
        record: One verified and acknowledged original container occurrence.

    Returns:
        Selected requested options, optional reported AppArmor category, and list presence.
    """

    options = OptionalFields(record.get("HostConfig")).get("SecurityOpt")
    selected: dict[str, object] = dict.fromkeys(_ISOLATION_OPTIONS.values())

    if options is not None:
        for index, option in enumerate(Items(options, 64)):
            text = Text(option)
            name, separator, value = text.partition("=")

            if not separator:
                name, separator, value = text.partition(":")

            field = _ISOLATION_OPTIONS.get(name)

            if field is None:
                continue

            if selected[field] is not None:
                raise ValueError("Docker isolation options repeat a selected declaration")

            selected[field] = {
                "source_index": index,
                "value": SecurityOptionValue(name, separator, value),
            }

    reported = record.get("AppArmorProfile")
    profile = None if reported is None else Text(reported)

    return {
        "security_opt_recorded": options is not None,
        **selected,
        "reported_apparmor": SecurityOptionValue("apparmor", "=", profile) if profile else None,
    }


def ViewRetainedDockerIsolation(workspaceRoot: Path,
                                inspectRecordReference: str) -> dict[str, object]:
    """Review isolation declarations from one acknowledged original Docker inspect acquisition.

    Args:
        workspaceRoot: Existing or relocated workspace owning the selected source.
        inspectRecordReference: Exact original manifest acknowledged by the Docker runtime import.

    Returns:
        Bounded schema-one view identifying the saved basis and original declarations.

    Raises:
        ValueError: A selection, source, saved membership or final owner basis is inconsistent.
        EvidenceError: The selected original fails its owning storage checks.
        OSError: Selected original files or required owning state cannot be opened.
    """

    return ViewRetainedDockerInspect(workspaceRoot, inspectRecordReference, reviewKind="isolation")


def DockerLifecycleDiagnostics(record: dict[str, object], sourceIndex: int) -> dict[str, object]:
    """Project the selected reported diagnostics and their original JSON Pointers.

    Args:
        record: One exact original container inspect occurrence.
        sourceIndex: Original zero-based array position of the occurrence.

    Returns:
        The selected named fields, each with a literal value and location or unknown.
    """

    restartCount = record.get("RestartCount")

    if restartCount is not None and (
        type(restartCount) is not int or not 0 <= restartCount <= _MAX_RESTART_COUNT
    ):
        raise ValueError("Docker reported restart count is outside its non-negative integer bound")

    state = OptionalFields(record.get("State"))
    selected = (
        ("reported_restart_count", "RestartCount", restartCount),
        ("reported_restarting", "State/Restarting", OptionalBool(state.get("Restarting"))),
        ("reported_paused", "State/Paused", OptionalBool(state.get("Paused"))),
        ("reported_oom_killed", "State/OOMKilled", OptionalBool(state.get("OOMKilled"))),
    )

    return {
        name: None if value is None else {
            "value": value, "source_pointer": f"/{sourceIndex}/{path}",
        }
        for name, path, value in selected
    }


def ViewRetainedDockerInspect(
    workspaceRoot: Path, inspectRecordReference: str, *,
    reviewKind: Literal["isolation", "lifecycle"],
) -> dict[str, object]:
    """Verify one retained original and project the chosen Docker review.

    Args:
        workspaceRoot: Existing workspace that acknowledges the original acquisition.
        inspectRecordReference: Exact manifest identity of the selected Docker inspect.
        reviewKind: The isolation or lifecycle projection to return.

    Returns:
        The selected Docker review with exact source and saved owner attribution.
    """

    workspaceStore = LocalWorkspaceStore(workspaceRoot)
    workspace = workspaceStore.Open()
    modelStore = LocalModelStore(workspaceStore.root)
    model = modelStore.Open()

    if model.workspace_id != workspace.workspace_id:
        raise ValueError(f"Docker {reviewKind} owners belong to different workspaces")

    evidence = RuntimeEvidenceStore(workspaceStore.root / "evidence", profile=_PROFILE)
    record, fact, raw = ReadSelectedInspect(evidence, workspace, model, inspectRecordReference)
    limits = DockerInventoryLimits()
    records = Decode(raw, limits, sourceOrder=True)
    containers = RetainedContainerRows(enumerate(records), workspace, model, fact.provenance,
                                       limits)

    for sourceIndex, (row, item) in enumerate(zip(containers, records, strict=True)):
        if reviewKind == "isolation":
            row["isolation"] = IsolationDeclarations(item)

        else:
            row["lifecycle"] = DockerLifecycleDiagnostics(item, sourceIndex)

    result: dict[str, object] = {
        "schema_version": 1,
        "workspace_id": workspace.workspace_id,
        "workspace_revision": workspace.revision,
        "model_revision": model.revision,
        "snapshot_sha256": ReportSnapshot(model).SnapshotDigest(),
        "inspect_record_reference": record.evidence_id,
        "inspect_source_sha256": record.reference.sha256,
        "inspect_source_observation_reference": fact.Reference(),
        "inspect_host_reference": fact.subject_reference,
        "inspect_scope_reference": record.provenance.scope_reference,
        "container_count": len(containers),
        "containers": containers,
    }

    if reviewKind == "isolation":
        result["effective_isolation"] = "not-assessed"

    if len(CanonicalModelJson(result)) > _MAX_RESULT_BYTES:
        raise ValueError(f"Docker {reviewKind} view exceeds its bounded result size")

    if (
        workspaceStore.Open() != workspace or modelStore.Open() != model
        or evidence.ReadManifest(record.evidence_id) != record
    ):
        raise ValueError(f"Docker {reviewKind} saved basis changed during verification")

    return result
