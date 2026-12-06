# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Internal read-only review of verified original Kubernetes List declarations."""

from __future__ import annotations

import re
from pathlib import Path
from typing import cast

from fuzzy1337.adapters.trivy import ParseJson
from fuzzy1337.evidence import EvidenceRecord, LocalEvidenceStore
from fuzzy1337.images import IMAGE_IMPORT_MAX_BYTES, Digest, Items, Record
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
_OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
_OCI_LAYERS = {"application/vnd.oci.image.layer.v1.tar" + suffix
               for suffix in ("", "+gzip", "+zstd")}
_MAX_MANIFEST_BYTES = 64 * 1024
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


def VerifyManifestConfig(
    store: LocalEvidenceStore, workspace: WorkspaceState, manifest: str,
    expected: str, config: str, scanScope: str,
) -> EvidenceRecord:
    """Check original OCI manifest custody and its native scan config descriptor.

    Args:
        store: Local owner of the retained original manifest.
        workspace: Reopened workspace with exact blob and acquisition acknowledgements.
        manifest: Caller-selected evidence record for one OCI image manifest.
        expected: Manifest SHA-256 from the selected repository-qualified image.
        config: Exact config SHA-256 established by native scan completion.
        scanScope: Registered artifact scope from the verified native scan acquisition.

    Returns:
        Original manifest acquisition after digest, provenance and descriptor checks.

    Raises:
        ValueError: Custody, digest domains or admitted OCI structure conflict.
        EvidenceError: An original manifest or blob fails its local integrity checks.
    """

    if manifest not in workspace.evidence_record_references:
        raise ValueError("OCI image manifest lacks its original workspace acknowledgement")

    record = store.ReadManifest(manifest)
    source = record.provenance
    ref = record.reference

    if (ref.role != "oci-image-manifest" or ref.media_type != _OCI_MANIFEST
        or ref not in workspace.evidence_references
        or not 1 <= ref.size_bytes <= _MAX_MANIFEST_BYTES
        or "sha256:" + ref.sha256 != expected or source.workspace_id != workspace.workspace_id
        or source.scope_reference != scanScope or source.source_version != "1"
        or source.source_id != "image.oci-manifest" or source.execution is not None
        or source.invocation_sha256 is not None):
        raise ValueError("OCI image manifest differs from the selected digest or original custody")

    data = ParseJson(store.Read(ref), _MAX_MANIFEST_BYTES)

    if (set(data) - {"schemaVersion", "mediaType", "config", "layers", "annotations"}
        or type(data.get("schemaVersion")) is not int or data["schemaVersion"] != 2
        or data.get("mediaType") != _OCI_MANIFEST
        or any(type(value) is not str for value in Record(data.get("annotations", {})).values())):
        raise ValueError("unsupported original OCI image manifest")

    descriptor = Record(data.get("config"))

    if descriptor.get("mediaType") != _OCI_CONFIG or config == expected or (
        Digest(descriptor.get("digest")) != config
    ):
        raise ValueError("OCI image manifest does not describe the scanned config")

    layers = [Record(item) for item in Items(data.get("layers"))]

    if any(type(layer.get("mediaType")) is not str or layer["mediaType"] not in _OCI_LAYERS
           for layer in layers):
        raise ValueError("unsupported original OCI layer media type")

    for item in [descriptor, *layers]:
        size = item.get("size")

        if (set(item) != {"mediaType", "digest", "size"} or type(size) is not int
            or not 1 <= size <= (1 << 63) - 1):
            raise ValueError("unsupported original OCI descriptor")

        Digest(item.get("digest"))

    return record


def MatchReportedUses(batch: InventoryBatch, rows: list[dict[str, object]],
                  selected: str, config: str) -> str | None:
    """Attribute only a uniquely named running regular container with a matching image ID.

    Args:
        batch: Candidates decoded from the acknowledged original Kubernetes List.
        rows: Matching configured container declarations to augment with observed use.
        selected: Repository-qualified OCI manifest proven by the caller.
        config: Native scan config independently bound to that manifest.

    Returns:
        The config when at least one original Pod status establishes its use.
        Other declarations retain an explicit unknown observation.
    """

    statuses = {Fields(item["metadata"])["uid"]: OptionalFields(item.get("status"))
                for item in batch.records if item["kind"] == "Pod"}
    digest = selected.rsplit("@", 1)[1]
    result = None

    for row in rows:
        row["reported_runtime_use"] = None

        if row["resource_kind"] != "Pod" or row["container_category"] != "regular":
            continue

        status = statuses[row["resource_uid"]]

        if status.get("phase") != "Running":
            continue

        matches = [Record(item) for item in Items(status.get("containerStatuses", []))
                   if Record(item).get("name") == row["container_name"]]

        if len(matches) != 1:
            continue

        item = matches[0]
        state = OptionalFields(item.get("state"))
        identity = item.get("containerID")

        if (set(state) != {"running"} or not isinstance(state["running"], dict)
            or not isinstance(identity, str)
            or not re.fullmatch(r"containerd://[a-f0-9]{64}", identity)
            or item.get("imageID") not in (selected, digest, "docker-pullable://" + selected)):
            continue

        row["reported_runtime_use"] = {"manifest_digest": digest, "config_digest": config}
        result = config

    return result


def ViewRetainedKubernetesImageUse(
    workspaceRoot: Path, listRecordReference: str, scanCompletionRecordReference: str,
    repositoryDigest: str, manifestRecordReference: str | None = None,
) -> dict[str, object]:
    """Join saved Kubernetes declarations to an original scan's exact repository alias.

    Args:
        workspaceRoot: Existing or relocated workspace owning both selected originals.
        listRecordReference: Exact acquisition acknowledged by the Kubernetes List import.
        scanCompletionRecordReference: Exact successful native image scan completion receipt.
        repositoryDigest: Exact digest-qualified image declaration appearing in the original List.
        manifestRecordReference: Optional acknowledged original OCI image manifest.

    Returns:
        Bounded schema-one association with current owner revisions and original evidence.
        With manifest proof, a matching running Pod status identifies the scanned config.
        Otherwise the running image remains unknown.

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
    manifest = None

    if manifestRecordReference is None:
        report = ParseJson(scan.report_stdout, IMAGE_IMPORT_MAX_BYTES)
        metadata = Record(report.get("Metadata"))

        if selected not in Items(metadata.get("RepoDigests", [])):
            raise ValueError("selected repository digest is absent from the original scan aliases")

    else:
        manifest = VerifyManifestConfig(
            LocalEvidenceStore(store.root), workspace, manifestRecordReference,
            selected.rsplit("@", 1)[1], scan.image.digest, scan.native.provenance.scope_reference,
        )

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

    if manifest is not None:
        result.update(
            association="configured-repository-digest-matches-verified-manifest-config",
            repository_descriptor_kind="manifest", manifest_record_reference=manifest.evidence_id,
            manifest_source_sha256=manifest.reference.sha256,
            running_image=MatchReportedUses(batch, rows, selected, scan.image.digest),
        )

    if len(CanonicalModelJson(result)) > _MAX_RESULT_BYTES:
        raise ValueError("Kubernetes image view exceeds its bounded result size")

    if (
        workspaceStore.Open() != workspace or modelStore.Open() != model
        or store.ReadManifest(record.evidence_id) != record
        or (manifest is not None and store.ReadManifest(manifest.evidence_id) != manifest)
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
