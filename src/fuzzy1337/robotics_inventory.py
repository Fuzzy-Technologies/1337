# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Build attributed robotics inventory records from supplied offline facts."""

from __future__ import annotations

from enum import StrEnum

from fuzzy1337.model import (
    ModelProvenance,
    ObjectIdentity,
    ObjectKind,
    Relation,
    RelationKind,
    SecurityObject,
)
from fuzzy1337.workspace import RequireWorkspaceText

__all__ = (
    "BuildRoboticsInventoryObject",
    "BuildRoboticsInventoryRelation",
    "RoboticsInventoryKind",
)


class RoboticsInventoryKind(StrEnum):
    """Classify a canonical Asset within the experimental robotics inventory profile."""

    ROBOT = "robot"
    COMPUTE_UNIT = "compute-unit"
    FIRMWARE = "firmware"


def RequireInventoryEvidence(provenance: ModelProvenance) -> None:
    """Require typed attribution with at least one evidence reference.

    Args:
        provenance: Attribution supplied for an inventory fact.

    Raises:
        ValueError: The attribution is untyped or lacks evidence references.
    """

    if not isinstance(provenance, ModelProvenance) or not provenance.evidence_references:
        raise ValueError("robotics inventory requires ModelProvenance with evidence references")


def BuildRoboticsInventoryObject(
    workspaceId: str, kind: RoboticsInventoryKind, key: str, *, provenance: ModelProvenance,
) -> SecurityObject:
    """Create an attributable Asset from a caller-owned inventory identity.

    Args:
        workspaceId: Identifier of the existing workspace that owns the fact.
        kind: Robotics inventory classification encoded in the canonical Asset key.
        key: Exact, stable, nonempty identity within the workspace and role.
        provenance: Attribution with at least one reference to the source evidence.

    Returns:
        Shared Asset with a role-qualified identity and immutable profile attributes.

    Raises:
        ValueError: The kind, identity, or required provenance is invalid.
    """

    if not isinstance(kind, RoboticsInventoryKind):
        raise ValueError("kind must be a RoboticsInventoryKind")

    RequireWorkspaceText(key, "robotics inventory key")
    RequireInventoryEvidence(provenance)

    return SecurityObject(
        ObjectIdentity(workspaceId, ObjectKind.ASSET, f"robotics/{kind.value}/{key}"),
        {"domain_profile": "robotics", "robotics_kind": kind.value}, (provenance,),
    )


def MatchesRole(item: SecurityObject, role: RoboticsInventoryKind) -> bool:
    """Check the profile marker, role, and canonical identity of an endpoint.

    Args:
        item: Candidate endpoint supplied to the relation builder.
        role: Expected role for that end of the declared relation.

    Returns:
        Whether the candidate is an Asset with the expected profile identity and markers.
    """

    if not isinstance(item, SecurityObject) or item.identity.kind is not ObjectKind.ASSET:
        return False

    prefix = f"robotics/{role.value}/"

    return (
        item.identity.key.startswith(prefix) and len(item.identity.key) > len(prefix)
        and item.attributes.get("domain_profile") == "robotics"
        and item.attributes.get("robotics_kind") == role.value
    )


def BuildRoboticsInventoryRelation(
    kind: RelationKind, source: SecurityObject, target: SecurityObject, *,
    provenance: ModelProvenance,
) -> Relation:
    """Create one explicit, directed robotics inventory relationship.

    Args:
        kind: CONTAINS for robot to compute unit, or DEPLOYED_ON for firmware to compute unit.
        source: Source Asset in the declared role for this relation.
        target: Compute-unit Asset in the same workspace as the source.
        provenance: Attribution with at least one reference supporting the relationship.

    Returns:
        Shared Relation using the object references and supplied provenance.

    Raises:
        ValueError: The edge kind, endpoint roles, workspace, or provenance is invalid.
    """

    if kind is RelationKind.CONTAINS:
        sourceRole = RoboticsInventoryKind.ROBOT

    elif kind is RelationKind.DEPLOYED_ON:
        sourceRole = RoboticsInventoryKind.FIRMWARE

    else:
        raise ValueError("robotics inventory requires CONTAINS or DEPLOYED_ON")

    if not MatchesRole(source, sourceRole) or not MatchesRole(
        target, RoboticsInventoryKind.COMPUTE_UNIT,
    ):
        raise ValueError("robotics inventory endpoints must match the declared roles and direction")

    if source.identity.workspace_id != target.identity.workspace_id:
        raise ValueError("robotics inventory endpoints must belong to the same workspace")

    RequireInventoryEvidence(provenance)

    return Relation(kind, source.Reference(), target.Reference(), provenance=(provenance,))
