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
    """Classify canonical Assets in the Experimental Robotics/CPS inventory profile v1."""

    ROBOT = "robot"
    COMPUTE_UNIT = "compute-unit"
    FIRMWARE = "firmware"
    UPDATE_ARTIFACT = "update-artifact"
    MIDDLEWARE_DOMAIN = "middleware-domain"
    MIDDLEWARE_NODE = "middleware-node"
    MIDDLEWARE_PARTICIPANT = "middleware-participant"
    TOPIC = "topic"
    SERVICE = "service"
    ACTION = "action"
    SENSOR = "sensor"
    ACTUATOR = "actuator"
    CONTROLLER = "controller"
    SAFETY_CONTROL = "safety-control"
    CONTROL_CHANNEL = "control-channel"
    TRUST_IDENTITY = "trust-identity"
    PHYSICAL_COMPONENT = "physical-component"


_PUBLICATION_ROLES = (
    (RoboticsInventoryKind.MIDDLEWARE_NODE, (RoboticsInventoryKind.TOPIC,)),
    (RoboticsInventoryKind.MIDDLEWARE_PARTICIPANT, (RoboticsInventoryKind.TOPIC,)),
)
_TRUST_TARGETS = (RoboticsInventoryKind.TRUST_IDENTITY,)
_RELATION_ROLES = {
    RelationKind.CONTAINS: (
        (RoboticsInventoryKind.ROBOT, (
            RoboticsInventoryKind.COMPUTE_UNIT, RoboticsInventoryKind.SENSOR,
            RoboticsInventoryKind.ACTUATOR, RoboticsInventoryKind.CONTROLLER,
            RoboticsInventoryKind.SAFETY_CONTROL, RoboticsInventoryKind.CONTROL_CHANNEL,
            RoboticsInventoryKind.PHYSICAL_COMPONENT,
        )),
        (RoboticsInventoryKind.MIDDLEWARE_DOMAIN, (
            RoboticsInventoryKind.MIDDLEWARE_NODE, RoboticsInventoryKind.MIDDLEWARE_PARTICIPANT,
            RoboticsInventoryKind.TOPIC, RoboticsInventoryKind.SERVICE,
            RoboticsInventoryKind.ACTION,
        )),
    ),
    RelationKind.DEPLOYED_ON: (
        (RoboticsInventoryKind.FIRMWARE, (RoboticsInventoryKind.COMPUTE_UNIT,)),
        (RoboticsInventoryKind.MIDDLEWARE_NODE, (RoboticsInventoryKind.COMPUTE_UNIT,)),
    ),
    RelationKind.PUBLISHES_TO: _PUBLICATION_ROLES,
    RelationKind.SUBSCRIBES_TO: _PUBLICATION_ROLES,
    RelationKind.DECLARED_TRUST: (
        (RoboticsInventoryKind.COMPUTE_UNIT, _TRUST_TARGETS),
        (RoboticsInventoryKind.MIDDLEWARE_NODE, _TRUST_TARGETS),
        (RoboticsInventoryKind.MIDDLEWARE_PARTICIPANT, _TRUST_TARGETS),
        (RoboticsInventoryKind.UPDATE_ARTIFACT, _TRUST_TARGETS),
    ),
    RelationKind.DECLARED_UPDATE: (
        (RoboticsInventoryKind.UPDATE_ARTIFACT, (
            RoboticsInventoryKind.FIRMWARE, RoboticsInventoryKind.COMPUTE_UNIT,
        )),
    ),
    RelationKind.DECLARED_COMMUNICATION: (
        (RoboticsInventoryKind.COMPUTE_UNIT, (RoboticsInventoryKind.COMPUTE_UNIT,)),
        (RoboticsInventoryKind.MIDDLEWARE_NODE, (
            RoboticsInventoryKind.MIDDLEWARE_NODE, RoboticsInventoryKind.SERVICE,
            RoboticsInventoryKind.ACTION, RoboticsInventoryKind.CONTROL_CHANNEL,
        )),
    ),
    RelationKind.DECLARED_REACHABILITY: (
        (RoboticsInventoryKind.COMPUTE_UNIT, (RoboticsInventoryKind.COMPUTE_UNIT,)),
        (RoboticsInventoryKind.MIDDLEWARE_NODE, (RoboticsInventoryKind.MIDDLEWARE_NODE,)),
    ),
    RelationKind.DECLARED_CONTROL: (
        (RoboticsInventoryKind.CONTROLLER, (RoboticsInventoryKind.ACTUATOR,)),
        (RoboticsInventoryKind.SAFETY_CONTROL, (RoboticsInventoryKind.CONTROLLER,)),
        (RoboticsInventoryKind.CONTROL_CHANNEL, (RoboticsInventoryKind.CONTROLLER,)),
    ),
    RelationKind.DECLARED_PHYSICAL_INFLUENCE: (
        (RoboticsInventoryKind.ACTUATOR, (RoboticsInventoryKind.PHYSICAL_COMPONENT,)),
    ),
}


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
    """Create one directed v1 inventory declaration from supplied evidence attribution.

    Args:
        kind: RelationKind defined by the Robotics/CPS inventory profile.
        source: Profile Asset in an allowed source role for this kind.
        target: Distinct profile Asset in an allowed role and the same workspace.
        provenance: Attribution with at least one reference supporting the relationship.

    Returns:
        Shared Relation using the references and provenance, with no inferred facts.

    Raises:
        ValueError: The edge kind, endpoint roles, workspace, or provenance is invalid.
    """

    if not isinstance(kind, RelationKind) or kind not in _RELATION_ROLES:
        raise ValueError("robotics inventory requires a profile v1 RelationKind")

    if not any(
        MatchesRole(source, sourceRole) and any(MatchesRole(target, role) for role in targetRoles)
        for sourceRole, targetRoles in _RELATION_ROLES[kind]
    ):
        raise ValueError("robotics inventory endpoints must match the declared roles and direction")

    if source.identity.workspace_id != target.identity.workspace_id:
        raise ValueError("robotics inventory endpoints must belong to the same workspace")

    RequireInventoryEvidence(provenance)

    return Relation(kind, source.Reference(), target.Reference(), provenance=(provenance,))
