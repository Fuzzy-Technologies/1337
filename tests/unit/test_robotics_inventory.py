# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Exercise the identity, attribution, and edge direction of offline robotics inventory."""

from dataclasses import replace

import pytest

from fuzzy1337.adapters import EvidenceReference
from fuzzy1337.model import (
    ModelProvenance,
    ModelState,
    ObjectIdentity,
    ObjectKind,
    Relation,
    RelationKind,
)
from fuzzy1337.robotics_inventory import (
    BuildRoboticsInventoryObject,
    BuildRoboticsInventoryRelation,
    RoboticsInventoryKind,
)

EVIDENCE_DIGEST = "a" * 64
PROVENANCE = ModelProvenance(
    "offline-inventory", "record:inventory", "2026-12-02T00:00:00Z", "scope:synthetic",
    "target:synthetic", evidence_references=(
        EvidenceReference("inventory", f"blobs/sha256/{EVIDENCE_DIGEST}", EVIDENCE_DIGEST,
                          "application/json", 2),
    ),
)


@pytest.mark.parametrize("kind", tuple(RoboticsInventoryKind))
def test_AssetIdentityIncludesRoleButExcludesAttribution(kind):
    """Role-qualified names do not collide with ordinary assets or change across observations."""

    item = BuildRoboticsInventoryObject("synthetic", kind, "unit-a", provenance=PROVENANCE)
    later = replace(PROVENANCE, run_reference="record:later")
    refreshed = BuildRoboticsInventoryObject("synthetic", kind, "unit-a", provenance=later)

    assert item.identity == ObjectIdentity("synthetic", ObjectKind.ASSET,
                                           f"robotics/{kind.value}/unit-a"), "Unexpected identity"
    assert item.attributes == {
        "domain_profile": "robotics", "robotics_kind": kind.value,
    }, "Robotics role was lost"
    assert item.provenance == (PROVENANCE,), "Asset evidence was lost"
    assert refreshed.Reference() == item.Reference(), "Attribution changed asset identity"
    ordinary = ObjectIdentity("synthetic", ObjectKind.ASSET, "unit-a")
    assert ordinary.Reference() != item.Reference(), "Qualified and ordinary identities collided"


@pytest.mark.parametrize("kind,key,provenance,message", [
    ("robot", "a", PROVENANCE, "RoboticsInventoryKind"),
    (RoboticsInventoryKind.ROBOT, "", PROVENANCE, "robotics inventory key"),
    (RoboticsInventoryKind.ROBOT, "a\nb", PROVENANCE, "robotics inventory key"),
    (RoboticsInventoryKind.ROBOT, "a" * 4096, PROVENANCE, "exceeds the size limit"),
    (RoboticsInventoryKind.ROBOT, "a", None, "evidence references"),
    (RoboticsInventoryKind.ROBOT, "a", replace(PROVENANCE, evidence_references=()),
     "evidence references"),
])
def test_RoboticsBuilderRejectsInvalidInput(kind, key, provenance, message):
    """Reject untyped kinds, keys outside model bounds, and missing evidence links."""

    with pytest.raises(ValueError, match=message):
        BuildRoboticsInventoryObject("synthetic", kind, key, provenance=provenance)


@pytest.mark.parametrize("kind,sourceRole", [
    (RelationKind.CONTAINS, RoboticsInventoryKind.ROBOT),
    (RelationKind.DEPLOYED_ON, RoboticsInventoryKind.FIRMWARE),
])
def test_DeclaredEdgeKeepsDirectedEndpointsAndSeparateIdentity(kind, sourceRole):
    """Use canonical relation identity and retain independent edge provenance."""

    source = BuildRoboticsInventoryObject("synthetic", sourceRole, "a", provenance=PROVENANCE)
    target = BuildRoboticsInventoryObject(
        "synthetic", RoboticsInventoryKind.COMPUTE_UNIT, "a", provenance=PROVENANCE,
    )
    edgeSource = replace(PROVENANCE, run_reference="record:relation")
    edge = BuildRoboticsInventoryRelation(kind, source, target, provenance=edgeSource)
    related = Relation(RelationKind.RELATED_TO, source.Reference(), target.Reference(),
                       provenance=(edgeSource,))

    assert (edge.kind, edge.source_reference, edge.target_reference) == (
        kind, source.Reference(), target.Reference(),
    ), "Edge type or direction changed"
    assert edge.provenance == (edgeSource,), "Relation evidence was lost"
    assert edge.Reference() != related.Reference(), "Inventory edge collapsed into related-to"


def test_RelationRejectsUnsupportedKindsAndInvalidEndpoints():
    """Invalid inventory facts fail at the builder before a caller can apply them."""

    robot = BuildRoboticsInventoryObject(
        "synthetic", RoboticsInventoryKind.ROBOT, "a", provenance=PROVENANCE,
    )
    compute = BuildRoboticsInventoryObject(
        "synthetic", RoboticsInventoryKind.COMPUTE_UNIT, "a", provenance=PROVENANCE,
    )
    foreign = replace(compute, identity=ObjectIdentity("another", ObjectKind.ASSET,
                                                       compute.identity.key))

    for kind in (RelationKind.RELATED_TO, "contains"):
        with pytest.raises(ValueError, match="requires a profile v1 RelationKind"):
            BuildRoboticsInventoryRelation(kind, robot, compute, provenance=PROVENANCE)

    for source, target in (
        (compute, robot), (None, compute), (robot, robot),
        (robot, replace(compute, identity=ObjectIdentity(
            "synthetic", ObjectKind.HOST, "127.0.0.1",
        ))),
        (robot, replace(compute, identity=ObjectIdentity("synthetic", ObjectKind.ASSET, "ci:a"))),
        (robot, replace(compute, identity=ObjectIdentity(
            "synthetic", ObjectKind.ASSET, "robotics/compute-unit/",
        ))),
        (robot, replace(compute, attributes={"robotics_kind": "compute-unit"})),
        (robot, replace(compute, attributes={"domain_profile": "robotics"})),
    ):
        with pytest.raises(ValueError, match="roles and direction"):
            BuildRoboticsInventoryRelation(RelationKind.CONTAINS, source, target,
                                           provenance=PROVENANCE)

    with pytest.raises(ValueError, match="same workspace"):
        BuildRoboticsInventoryRelation(RelationKind.CONTAINS, robot, foreign,
                                       provenance=PROVENANCE)

    with pytest.raises(ValueError, match="evidence references"):
        BuildRoboticsInventoryRelation(RelationKind.CONTAINS, robot, compute,
                                       provenance=replace(PROVENANCE, evidence_references=()))


def test_RelationRejectsSelfLoopInSameRole():
    """A same-role association still needs two different inventory identities."""

    compute = BuildRoboticsInventoryObject(
        "synthetic", RoboticsInventoryKind.COMPUTE_UNIT, "a", provenance=PROVENANCE,
    )

    with pytest.raises(ValueError, match="requires distinct endpoints"):
        BuildRoboticsInventoryRelation(
            RelationKind.DECLARED_COMMUNICATION, compute, compute, provenance=PROVENANCE,
        )


def test_ModelValidatesDeploymentEvidenceAndDistinctEndpoints():
    """The shared model requires attributable deployment facts with two different endpoints."""

    firmware = BuildRoboticsInventoryObject(
        "synthetic", RoboticsInventoryKind.FIRMWARE, "a", provenance=PROVENANCE,
    )
    compute = BuildRoboticsInventoryObject(
        "synthetic", RoboticsInventoryKind.COMPUTE_UNIT, "a", provenance=PROVENANCE,
    )

    with pytest.raises(ValueError, match="requires evidence references"):
        Relation(RelationKind.DEPLOYED_ON, firmware.Reference(), compute.Reference(),
                 provenance=(replace(PROVENANCE, evidence_references=()),))

    with pytest.raises(ValueError, match="requires distinct endpoints"):
        Relation(RelationKind.DEPLOYED_ON, firmware.Reference(), firmware.Reference(),
                 provenance=(PROVENANCE,))

    deployment = BuildRoboticsInventoryRelation(RelationKind.DEPLOYED_ON, firmware, compute,
                                                provenance=PROVENANCE)
    state, _ = ModelState("synthetic").Apply(objects=(firmware, compute), relations=(deployment,))
    document = state.ToDict()
    document["relations"][0]["provenance"][0]["evidence_references"] = []

    with pytest.raises(ValueError, match="requires evidence references"):
        ModelState.FromDict(document)
