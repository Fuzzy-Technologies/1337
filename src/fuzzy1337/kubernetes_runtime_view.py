# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Internal read-only review of verified original Kubernetes List declarations."""

from __future__ import annotations

from pathlib import Path
from typing import cast

from fuzzy1337.adapters.trivy import ParseJson
from fuzzy1337.images import IMAGE_IMPORT_MAX_BYTES, Items, Record
from fuzzy1337.kubernetes_inventory import (
    BuildInventoryCandidates,
    Fields,
    ImageDeclaration,
    InventoryBatch,
    KubernetesInventoryLimits,
    OptionalFields,
)
from fuzzy1337.model import CanonicalModelJson, LocalModelStore, ModelState
from fuzzy1337.native_image_completion import VerifyNativeImageScanCompletion
from fuzzy1337.reporting import ReportSnapshot
from fuzzy1337.runtime_commands import ReadAcknowledgedRuntimeSource, RuntimeEvidenceStore
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceState

_MAX_RESULT_BYTES = 32 * 1024
_MAX_ROLLOUT_RESULT_BYTES = 128 * 1024
_MAX_ROLLOUT_REPLICAS = (1 << 31) - 1
_MAX_ROLLOUT_GENERATION = (1 << 63) - 1
_PROFILE = "kubernetes-list"
_CONTAINER_MEMBERSHIP = ("asset_type", "provider", "resource_reference", "container_name",
                         "container_category", "configured_image", "image_digest_kind")
_RESOURCE_MEMBERSHIP = ("asset_type", "provider", "cluster_reference", "api_version",
                        "resource_kind", "resource_uid", "name", "namespace")

__all__ = ["ViewRetainedKubernetesImageUse", "ViewRetainedKubernetesRollout"]


def MatchDeclarations(
    batch: InventoryBatch, workspace: WorkspaceState, model: ModelState, repositoryDigest: str,
) -> list[dict[str, object]]:
    """Require matching original declarations and current saved memberships.

    Args:
        batch: Candidates derived from the exact selected List original.
        workspace: Frozen workspace owning the imported objects.
        model: Frozen model containing saved facts and associations.
        repositoryDigest: Exact digest-qualified image declaration selected by the caller.

    Returns:
        Deterministic rows containing current canonical references and original observations.
    """

    savedObjects = {item.Reference(): item for item in model.objects}
    savedRelations = {item.Reference(): item for item in model.relations}
    savedObservations = {item.Reference() for item in model.observations}
    declarations = {item.target_reference: item for item in batch.relations.values()
                    if item.attributes.get("association") == "declared-container"}
    observations: dict[str, set[str]] = {}
    workspaceObjects = set(workspace.object_references)
    rows: list[dict[str, object]] = []

    for observation in batch.observations:
        observations.setdefault(observation.subject_reference, set()).add(observation.Reference())

    for containerReference, container in sorted(batch.objects.items()):
        if container.attributes.get("asset_type") != "kubernetes-container-declaration" or (
            container.attributes.get("configured_image") != repositoryDigest
        ):
            continue

        declared = declarations[containerReference]
        resourceReference = declared.source_reference
        resource = batch.objects[resourceReference]
        relationReference = declared.Reference()

        for reference, expected, keys in (
            (resourceReference, resource, _RESOURCE_MEMBERSHIP),
            (containerReference, container, _CONTAINER_MEMBERSHIP),
        ):
            actual = savedObjects.get(reference)

            if actual is None or reference not in workspaceObjects or (
                batch.provenance not in actual.provenance
                or any(key not in actual.attributes
                       or actual.attributes[key] != expected.attributes[key] for key in keys)
            ):
                raise ValueError("Kubernetes declaration lacks exact saved object membership")

        actualRelation = savedRelations.get(relationReference)

        if actualRelation is None or batch.provenance not in actualRelation.provenance or any(
            actualRelation.attributes.get(key) != value
            for key, value in declared.attributes.items()
        ):
            raise ValueError("Kubernetes declaration lacks its exact saved containment relation")

        originalFacts = (observations[resourceReference] | observations[containerReference]
                         | observations[relationReference])

        if not originalFacts <= savedObservations:
            raise ValueError("Kubernetes declaration lacks original saved observations")

        rows.append({
            "resource_reference": resourceReference,
            "resource_kind": resource.attributes["resource_kind"],
            "resource_uid": resource.attributes["resource_uid"],
            "container_reference": containerReference,
            "container_name": container.attributes["container_name"],
            "container_category": container.attributes["container_category"],
            "declaration_relation_reference": relationReference,
            "original_observation_references": sorted(originalFacts),
        })

    if not rows:
        raise ValueError("selected Kubernetes List has no matching image declaration")

    return rows


def ViewRetainedKubernetesImageUse(
    workspaceRoot: Path, listRecordReference: str, scanCompletionRecordReference: str,
    repositoryDigest: str,
) -> dict[str, object]:
    """Join saved Kubernetes declarations to an original scan's exact repository alias.

    Args:
        workspaceRoot: Existing or relocated workspace owning both selected originals.
        listRecordReference: Exact acquisition acknowledged by the Kubernetes List import.
        scanCompletionRecordReference: Exact successful native image scan completion receipt.
        repositoryDigest: Literal repository and digest text appearing in both selected sources.

    Returns:
        Bounded schema-one association with current owner revisions and original evidence.
        The running image identity and registry descriptor kind remain unknown.

    Raises:
        ValueError: A selection, attribution, membership or saved owner basis conflicts.
        EvidenceError: Selected original evidence fails its integrity checks.
        OSError: Selected originals or saved owners cannot be opened.
    """

    selected = ImageDeclaration(repositoryDigest)

    if "@" not in selected or type(scanCompletionRecordReference) is not str:
        raise ValueError("Kubernetes image view requires a repository digest and scan receipt")

    workspaceStore = LocalWorkspaceStore(workspaceRoot)
    workspace = workspaceStore.Open()
    modelStore = LocalModelStore(workspaceStore.root)
    model = modelStore.Open()

    if workspace.workspace_id != model.workspace_id:
        raise ValueError("Kubernetes image view owners belong to different workspaces")

    store = RuntimeEvidenceStore(workspaceStore.root / "evidence", profile=_PROFILE)
    record, fact, raw = ReadAcknowledgedRuntimeSource(store, workspace, model, listRecordReference)
    scan = VerifyNativeImageScanCompletion(workspaceStore.root, scanCompletionRecordReference)
    report = ParseJson(scan.report_stdout, IMAGE_IMPORT_MAX_BYTES)
    metadata = Record(report.get("Metadata"))

    if selected not in Items(metadata.get("RepoDigests", [])):
        raise ValueError("selected repository digest is absent from the original scan aliases")

    batch = BuildInventoryCandidates(model, fact.provenance, fact.subject_reference, raw,
                                      KubernetesInventoryLimits())
    rows = MatchDeclarations(batch, workspace, model, selected)
    result: dict[str, object] = {
        "schema_version": 1,
        "workspace_id": workspace.workspace_id,
        "workspace_revision": workspace.revision,
        "model_revision": model.revision,
        "snapshot_sha256": ReportSnapshot(model).SnapshotDigest(),
        "association": "configured-repository-digest-matches-scan-alias",
        "repository_digest": selected,
        "running_image": None,
        "repository_descriptor_kind": None,
        "scan_image_config_id": scan.image.digest,
        "scan_image_config_reference": scan.image.Object(model.workspace_id).Reference(),
        "scan_completion_record_reference": scanCompletionRecordReference,
        "list_record_reference": record.evidence_id,
        "list_source_sha256": record.reference.sha256,
        "list_source_observation_reference": fact.Reference(),
        "list_cluster_reference": fact.subject_reference,
        "containers": rows,
    }

    if len(CanonicalModelJson(result)) > _MAX_RESULT_BYTES:
        raise ValueError("Kubernetes image view exceeds its bounded result size")

    if (
        workspaceStore.Open() != workspace or modelStore.Open() != model
        or store.ReadManifest(record.evidence_id) != record
        or any(store.ReadManifest(original.evidence_id) != original
               for original in scan.native.records)
    ):
        raise ValueError("Kubernetes image view saved basis changed during verification")

    store.ReadManifest(scanCompletionRecordReference)

    return result


def OptionalRolloutInteger(value: object, maximum: int) -> int | None:
    """Keep an explicit nonnegative API integer or an unknown value.

    Args:
        value: Original selected count or generation, or None for unknown.
        maximum: Inclusive bound for the selected API integer type.

    Returns:
        Exact recorded integer or None.
    """

    if value is not None and (type(value) is not int or not 0 <= value <= maximum):
        raise ValueError("Kubernetes rollout review requires a bounded nonnegative integer")

    return value


def WorkloadRolloutFacts(original: dict[str, object], metadata: dict[str, object],
                         kind: str) -> dict[str, object]:
    """Project replica counts and generations from one selected saved workload.

    Args:
        original: Exact decoded workload record from the acknowledged List.
        metadata: Original metadata for that workload.
        kind: Verified Deployment or StatefulSet kind.

    Returns:
        Selected configured, reported and unknown rollout fields.
    """

    spec = OptionalFields(original.get("spec"))
    status = OptionalFields(original.get("status"))
    current = status.get("currentReplicas") if kind == "StatefulSet" else None
    unavailable = status.get("unavailableReplicas") if kind == "Deployment" else None

    return {
        "configured_replicas": OptionalRolloutInteger(spec.get("replicas"), _MAX_ROLLOUT_REPLICAS),
        "metadata_generation": OptionalRolloutInteger(metadata.get("generation"),
                                                      _MAX_ROLLOUT_GENERATION),
        "reported_observed_generation": OptionalRolloutInteger(status.get("observedGeneration"),
                                                               _MAX_ROLLOUT_GENERATION),
        "reported_replicas": OptionalRolloutInteger(status.get("replicas"), _MAX_ROLLOUT_REPLICAS),
        "reported_updated_replicas": OptionalRolloutInteger(status.get("updatedReplicas"),
                                                            _MAX_ROLLOUT_REPLICAS),
        "reported_ready_replicas": OptionalRolloutInteger(status.get("readyReplicas"),
                                                          _MAX_ROLLOUT_REPLICAS),
        "reported_available_replicas": OptionalRolloutInteger(status.get("availableReplicas"),
                                                              _MAX_ROLLOUT_REPLICAS),
        "reported_current_replicas": OptionalRolloutInteger(current, _MAX_ROLLOUT_REPLICAS),
        "reported_unavailable_replicas": OptionalRolloutInteger(unavailable, _MAX_ROLLOUT_REPLICAS),
    }


def MatchRolloutWorkloads(
    batch: InventoryBatch, workspace: WorkspaceState, model: ModelState,
) -> list[dict[str, object]]:
    """Join selected List records to saved UID identities and their immutable original facts.

    Args:
        batch: Candidates derived from the exact selected List original.
        workspace: Saved workspace that owns the workload references.
        model: Saved model that owns the workload identities and original observations.

    Returns:
        Verified workload rows ordered by UID.
    """

    savedObjects = {item.Reference(): item for item in model.objects}
    workspaceObjects = set(workspace.object_references)
    savedObservations = {item.Reference() for item in model.observations}
    originalFacts = {item.subject_reference: item.Reference() for item in batch.observations
                     if item.kind == "kubernetes-list-fact"}
    rows: list[dict[str, object]] = []

    for original in batch.records:
        kind = cast(str, original["kind"])

        if kind not in {"Deployment", "StatefulSet"}:
            continue

        metadata = Fields(original["metadata"])
        name, namespace = cast(str, metadata["name"]), cast(str, metadata["namespace"])
        expected = batch.resources[(kind, name, namespace)]
        reference = expected.Reference()
        actual = savedObjects.get(reference)

        if actual is None or reference not in workspaceObjects or (
            batch.provenance not in actual.provenance
            or any(key not in actual.attributes or (
                actual.attributes[key] != expected.attributes[key]
            ) for key in _RESOURCE_MEMBERSHIP)
        ):
            raise ValueError("Kubernetes rollout review lacks exact saved workload membership")

        factReference = originalFacts[reference]

        if factReference not in savedObservations:
            raise ValueError("Kubernetes rollout review lacks its original saved observation")

        rows.append({
            "resource_reference": reference,
            "resource_kind": kind,
            "resource_uid": metadata["uid"],
            "name": name,
            "namespace": namespace,
            "original_observation_reference": factReference,
            **WorkloadRolloutFacts(original, metadata, kind),
        })

    return rows


def ViewRetainedKubernetesRollout(
    workspaceRoot: Path, listRecordReference: str,
) -> dict[str, object]:
    """Review captured Deployment and StatefulSet replica and generation fields.

    Args:
        workspaceRoot: Existing or relocated workspace owning the selected import.
        listRecordReference: Exact acquisition acknowledged by the Kubernetes List import.

    Returns:
        Bounded schema-one view with saved owner revisions and source-attributed workload rows.
        Status freshness, effective rollout and physical reachability remain unknown.

    Raises:
        ValueError: A selection, rollout value, membership or saved owner basis conflicts.
        EvidenceError: The selected original fails its integrity checks.
        OSError: The selected original or saved owners cannot be opened.
    """

    workspaceStore = LocalWorkspaceStore(workspaceRoot)
    workspace = workspaceStore.Open()
    modelStore = LocalModelStore(workspaceStore.root)
    model = modelStore.Open()

    if workspace.workspace_id != model.workspace_id:
        raise ValueError("Kubernetes rollout review owners belong to different workspaces")

    store = RuntimeEvidenceStore(workspaceStore.root / "evidence", profile=_PROFILE)
    record, fact, raw = ReadAcknowledgedRuntimeSource(store, workspace, model, listRecordReference)
    batch = BuildInventoryCandidates(model, fact.provenance, fact.subject_reference, raw,
                                      KubernetesInventoryLimits())
    rows = MatchRolloutWorkloads(batch, workspace, model)
    result: dict[str, object] = {
        "schema_version": 1,
        "workspace_id": workspace.workspace_id,
        "workspace_revision": workspace.revision,
        "model_revision": model.revision,
        "snapshot_sha256": ReportSnapshot(model).SnapshotDigest(),
        "list_record_reference": record.evidence_id,
        "list_source_sha256": record.reference.sha256,
        "list_source_observation_reference": fact.Reference(),
        "list_cluster_reference": fact.subject_reference,
        "workload_count": len(rows),
        "workloads": rows,
        "status_freshness": None,
        "effective_rollout": None,
        "physical_reachability": None,
    }

    if len(CanonicalModelJson(result)) > _MAX_ROLLOUT_RESULT_BYTES:
        raise ValueError("Kubernetes rollout review exceeds its bounded result size")

    if (
        workspaceStore.Open() != workspace or modelStore.Open() != model
        or store.ReadManifest(record.evidence_id) != record
    ):
        raise ValueError("Kubernetes rollout review saved basis changed during verification")

    return result
