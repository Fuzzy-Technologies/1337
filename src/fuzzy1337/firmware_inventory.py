# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Import supplied firmware and deployment inventory into the shared workspace model."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from pathlib import Path

from fuzzy1337.adapters import EvidenceReference
from fuzzy1337.adapters.contracts import RequireIdentifier
from fuzzy1337.evidence import (
    EvidenceIntegrityError,
    EvidenceProvenance,
    EvidenceRecord,
    LocalEvidenceStore,
    NormalizeEvidenceTime,
    RequireEvidenceDigest,
)
from fuzzy1337.model import (
    LocalModelStore,
    ModelProvenance,
    ModelState,
    ObjectIdentity,
    ObjectKind,
    Observation,
    PrepareModelState,
    Relation,
    RelationKind,
    SecurityObject,
)
from fuzzy1337.robotics_inventory import (
    BuildRoboticsInventoryObject,
    BuildRoboticsInventoryRelation,
    RoboticsInventoryKind,
)
from fuzzy1337.workspace import (
    LocalWorkspaceStore,
    RejectWorkspaceConstant,
    RequireWorkspaceInteger,
    RequireWorkspaceText,
    StoragePathInfo,
    UniqueWorkspaceObject,
    WorkspaceFields,
)

__all__ = ("FirmwareInventoryImport", "ImportFirmwareInventory")

_MAX_SOURCE_BYTES = 64 * 1024
_MAX_TEXT_LENGTH = 160
_MAX_DEPLOYMENTS = 32
_SOURCE_ROLE = "firmware-inventory"
_SOURCE_MEDIA_TYPE = "application/json"
_REQUIRED_MATCH_FIELDS = frozenset({
    "artifact_kind", "domain_profile", "robotics_kind", "relationship",
})


@dataclass(frozen=True, slots=True)
class FirmwareInventoryImport:
    """Return canonical model references and verified original evidence for a saved import."""

    evidence: EvidenceRecord
    buildArtifactReference: str
    buildRelationReference: str
    firmwareReference: str
    computeUnitReferences: tuple[str, ...]
    deploymentReferences: tuple[str, ...]
    modelRevision: int


@dataclass(frozen=True, slots=True)
class InventorySource:
    """Carry validated source claims without granting any operation against a device."""

    provenance: EvidenceProvenance
    buildKey: str
    buildDigest: str
    firmwareKey: str
    firmwareDigest: str
    firmwareVersion: str
    computeKeys: tuple[str, ...]


def InventoryText(value: object, fieldName: str) -> str:
    """Require bounded printable text with an exact spelling and no padding.

    Args:
        value: Supplied JSON field value.
        fieldName: Field label for an input diagnostic.

    Returns:
        Original value after validation.
    """

    value = RequireWorkspaceText(value, fieldName)

    if len(value) > _MAX_TEXT_LENGTH or value != value.strip() or not value.isprintable():
        raise ValueError(f"{fieldName} must be 1 to 160 printable characters without padding")

    return value


def InventoryKey(value: object, fieldName: str) -> str:
    """Accept only existing machine-identifier grammar for canonical identity components.

    Args:
        value: Supplied key or source identifier.
        fieldName: Field label for an input diagnostic.

    Returns:
        Original identifier after validation.
    """

    value = InventoryText(value, fieldName)
    RequireIdentifier(value, fieldName)

    return value


def Artifact(record: dict[str, object], fieldName: str) -> tuple[str, str]:
    """Read the declared key and digest shared by both artifact records.

    Args:
        record: Validated field mapping for one artifact.
        fieldName: Artifact label for an input diagnostic.

    Returns:
        Key and declared SHA-256 digest.
    """

    key = InventoryKey(record["key"], f"{fieldName} key")
    digest = InventoryText(record["declared_sha256"], f"{fieldName} declared_sha256")
    RequireEvidenceDigest(digest)

    return key, digest


def ReadSource(payload: bytes) -> InventorySource:
    """Admit only version-one JSON with exact fields, complete claims, and finite size.

    Args:
        payload: Original JSON bytes selected by the caller.

    Returns:
        Validated source metadata and exact declared inventory facts.
    """

    if type(payload) is not bytes or not 1 <= len(payload) <= _MAX_SOURCE_BYTES:
        raise ValueError("firmware inventory must be 1 to 65536 bytes of UTF-8 JSON")

    try:
        document = json.loads(
            payload.decode("utf-8"), object_pairs_hook=UniqueWorkspaceObject,
            parse_constant=RejectWorkspaceConstant,
        )

    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("firmware inventory must be valid bounded UTF-8 JSON") from error

    record = WorkspaceFields(document, {
        "schema_version", "workspace_id", "source_id", "source_version", "scope_reference",
        "observed_at", "build_artifact", "firmware", "deployments",
    }, "firmware inventory")

    if RequireWorkspaceInteger(record["schema_version"], "schema_version") != 1:
        raise ValueError("unsupported firmware inventory schema version")

    build = WorkspaceFields(record["build_artifact"], {"key", "declared_sha256"}, "build_artifact")
    firmware = WorkspaceFields(
        record["firmware"], {"key", "declared_sha256", "version"}, "firmware",
    )
    buildKey, buildDigest = Artifact(build, "build_artifact")
    firmwareKey, firmwareDigest = Artifact(firmware, "firmware")
    firmwareVersion = InventoryText(firmware["version"], "firmware version")
    deployments = record["deployments"]

    if not isinstance(deployments, list) or not 1 <= len(deployments) <= _MAX_DEPLOYMENTS:
        raise ValueError("deployments must be an array of 1 to 32 declarations")

    computeKeys = tuple(InventoryKey(
        WorkspaceFields(item, {"compute_unit_key"}, "deployment")["compute_unit_key"],
        "compute_unit_key",
    ) for item in deployments)

    if len(set(computeKeys)) != len(computeKeys):
        raise ValueError("deployments must identify unique compute units")

    try:
        observedAt = NormalizeEvidenceTime(InventoryText(record["observed_at"], "observed_at"))

    except OverflowError as error:
        raise ValueError("observed_at is outside the supported UTC range") from error

    provenance = EvidenceProvenance(
        InventoryKey(record["workspace_id"], "workspace_id"),
        InventoryText(record["scope_reference"], "scope_reference"),
        InventoryKey(record["source_id"], "source_id"),
        InventoryText(record["source_version"], "source_version"), None, observedAt, observedAt,
    )

    return InventorySource(
        provenance, buildKey, buildDigest, firmwareKey, firmwareDigest, firmwareVersion,
        tuple(sorted(computeKeys)),
    )


def RequireCompatibleFacts(
    current: ModelState, objects: tuple[SecurityObject, ...], relations: tuple[Relation, ...],
) -> None:
    """Refuse existing identity conflicts while preserving other attributes and attribution.

    Args:
        current: Saved shared model before the import.
        objects: Proposed artifact and compute-unit assets.
        relations: Proposed build and deployment relationships.

    Raises:
        ValueError: A canonical identity already has an incompatible fact or role.
    """

    existingItems: tuple[SecurityObject | Relation, ...] = (*current.objects, *current.relations)
    incomingItems: tuple[SecurityObject | Relation, ...] = (*objects, *relations)
    saved = {item.Reference(): item for item in existingItems}

    for item in incomingItems:
        reference = item.Reference()
        existing = saved.get(reference)

        if existing is None:
            continue

        for key, value in item.attributes.items():
            if (key in _REQUIRED_MATCH_FIELDS or key in existing.attributes) and (
                existing.attributes.get(key) != value
            ):
                raise ValueError(f"conflicting firmware inventory field {key} at {reference}")


def PlanImport(
    current: ModelState, source: InventorySource, evidence: EvidenceRecord,
) -> tuple[ModelState, Observation, FirmwareInventoryImport]:
    """Plan one model revision and a persisted source fact without writing either store.

    Args:
        current: Model snapshot for collision checks and the planned revision basis.
        source: Validated inventory source.
        evidence: Expected immutable record for the original source bytes.

    Returns:
        Proposed model state, evidence manifest observation, and planned import receipt.
    """

    workspaceId = current.workspace_id
    provenance = ModelProvenance(
        source.provenance.source_id, f"firmware-inventory:{evidence.evidence_id}",
        source.provenance.finished_at, source.provenance.scope_reference,
        f"robotics/firmware/{source.firmwareKey}", source.provenance.source_version,
        (evidence.reference,),
    )
    buildArtifact = SecurityObject(
        ObjectIdentity(workspaceId, ObjectKind.ASSET, f"build-artifact/{source.buildKey}"),
        {"artifact_kind": "software-build", "declared_sha256": source.buildDigest},
        (provenance,),
    )
    buildReference = buildArtifact.Reference()
    firmware = BuildRoboticsInventoryObject(
        workspaceId, RoboticsInventoryKind.FIRMWARE, source.firmwareKey, provenance=provenance,
    )
    firmware = replace(firmware, attributes={
        **firmware.attributes, "declared_sha256": source.firmwareDigest,
        "version": source.firmwareVersion, "build_artifact_reference": buildReference,
    })
    firmwareReference = firmware.Reference()
    computeUnits = tuple(BuildRoboticsInventoryObject(
        workspaceId, RoboticsInventoryKind.COMPUTE_UNIT, key, provenance=provenance,
    ) for key in source.computeKeys)
    buildRelation = Relation(
        RelationKind.RELATED_TO, buildReference, firmwareReference,
        {"relationship": "firmware-build-source"}, (provenance,),
    )
    deployments = tuple(BuildRoboticsInventoryRelation(
        RelationKind.DEPLOYED_ON, firmware, item, provenance=provenance,
    ) for item in computeUnits)
    objects = (buildArtifact, firmware, *computeUnits)
    relations = (buildRelation, *deployments)
    RequireCompatibleFacts(current, objects, relations)
    observation = Observation(
        "robotics-firmware-source", firmwareReference, {"evidence_id": evidence.evidence_id},
        provenance,
    )
    proposed, _ = current.Apply(objects=objects, relations=relations, observations=(observation,))
    proposed, _ = PrepareModelState(proposed)
    receipt = FirmwareInventoryImport(
        evidence, buildReference, buildRelation.Reference(), firmwareReference,
        tuple(item.Reference() for item in computeUnits),
        tuple(item.Reference() for item in deployments), proposed.revision,
    )

    return proposed, observation, receipt


def OpenModel(store: LocalModelStore, workspaceId: str) -> tuple[ModelState, bool]:
    """Plan against an empty snapshot only when the model namespace is absent.

    Args:
        store: Canonical model owner in the selected workspace.
        workspaceId: Verified workspace identity for a possible empty initial state.

    Returns:
        Current or initial snapshot and whether the model already exists.
    """

    try:
        return store.Open(), True

    except FileNotFoundError:
        if StoragePathInfo(store.ValidatePaths()) is not None:
            raise

        return ModelState(workspaceId), False


def ImportFirmwareInventory(workspaceRoot: Path, payload: bytes) -> FirmwareInventoryImport:
    """Save one bounded, attributable software build, firmware and deployment inventory.

    Args:
        workspaceRoot: Existing local workspace named by the supplied record.
        payload: Exact authorized, non-secret version-one metadata JSON bytes.

    Returns:
        Saved shared-model references and the verified original JSON evidence record.

    Raises:
        ValueError: The record, workspace binding, saved model, or a fact is invalid.
        EvidenceError: Original JSON evidence cannot be published or verified.
        OSError: The owned workspace or model cannot be read or written.
        WorkspaceConflictError: The model revision changed before saving.
        WorkspaceBusyError: A concurrent writer owns the model namespace.
    """

    source = ReadSource(payload)
    workspace = LocalWorkspaceStore(workspaceRoot)
    workspaceId = workspace.Open().workspace_id

    if workspaceId != source.provenance.workspace_id:
        raise ValueError("firmware inventory belongs to another workspace")

    model = LocalModelStore(workspace.root)
    current, modelExists = OpenModel(model, workspaceId)
    digest = hashlib.sha256(payload).hexdigest()
    evidence = EvidenceRecord(EvidenceReference(
        _SOURCE_ROLE, f"blobs/sha256/{digest}", digest, _SOURCE_MEDIA_TYPE, len(payload),
    ), source.provenance)
    proposed, observation, receipt = PlanImport(current, source, evidence)
    evidenceStore = LocalEvidenceStore(workspace.root / "evidence")

    if observation not in current.observations:
        evidenceStore.Put(payload, _SOURCE_ROLE, _SOURCE_MEDIA_TYPE, source.provenance)

    if evidenceStore.Get(evidence.evidence_id) != evidence:
        raise EvidenceIntegrityError("stored firmware inventory evidence differs from its plan")

    if not modelExists:
        model.Create()

    model.Save(proposed, expected_revision=current.revision)

    return receipt
