# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Save a synthetic robotics inventory alongside ordinary IT in an existing workspace."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from fuzzy1337.evidence import EvidenceProvenance, EvidenceRecord, LocalEvidenceStore
from fuzzy1337.model import (
    CanonicalModelJson,
    LocalModelStore,
    ModelProvenance,
    ObjectIdentity,
    ObjectKind,
    Relation,
    RelationKind,
    SecurityObject,
)
from fuzzy1337.robotics_inventory import (
    BuildRoboticsInventoryObject,
    BuildRoboticsInventoryRelation,
    RoboticsInventoryKind,
)
from fuzzy1337.workspace import LocalWorkspaceStore

OBSERVED_AT = "2026-01-01T00:00:00Z"
SCOPE_REFERENCE = "scope:synthetic-inventory"
HOST_KEY = "192.0.2.10"
SOFTWARE_KEY = "example-inventory-agent"
ROBOT_KEY = "example-robot"
COMPUTE_KEY = "example-compute-unit"
FIRMWARE_KEY = "example-firmware"


def SaveFixtureEvidence(
    store: LocalEvidenceStore, workspaceId: str, sourceId: str,
    targetReference: str, payload: dict[str, object],
) -> tuple[EvidenceRecord, ModelProvenance]:
    """Store the fixed source document and attribute its model interpretation to those bytes."""

    source = EvidenceProvenance(
        workspaceId, SCOPE_REFERENCE, sourceId, "1", None, OBSERVED_AT, OBSERVED_AT,
    )
    record = store.Put(CanonicalModelJson(payload), "inventory", "application/json", source)
    provenance = ModelProvenance(
        sourceId, f"run:{sourceId}", OBSERVED_AT, SCOPE_REFERENCE, targetReference,
        source.source_version, (record.reference,),
    )

    return record, provenance


def Populate(workspaceRoot: Path) -> dict[str, object]:
    """Persist both attributed fact sets through the local workspace's canonical model owner.

    Args:
        workspaceRoot: Existing workspace dedicated to synthetic examples.

    Returns:
        Canonical object, relation and evidence references from the reopened snapshot.
    """

    workspaceId = LocalWorkspaceStore(workspaceRoot).Open().workspace_id
    model = LocalModelStore(workspaceRoot)
    evidence = LocalEvidenceStore(workspaceRoot / "evidence")

    try:
        current = model.Open()

    except FileNotFoundError:
        current = model.Create()

    hostIdentity = ObjectIdentity(workspaceId, ObjectKind.HOST, HOST_KEY)
    itRecord, itSource = SaveFixtureEvidence(
        evidence, workspaceId, "synthetic.it-inventory", hostIdentity.Reference(),
        {"host": HOST_KEY, "uses_technology": SOFTWARE_KEY},
    )
    host = SecurityObject(hostIdentity, {"label": "Synthetic inventory host"}, (itSource,))
    software = SecurityObject(
        ObjectIdentity(workspaceId, ObjectKind.TECHNOLOGY, SOFTWARE_KEY),
        {"label": "Synthetic inventory agent"}, (itSource,),
    )
    usesTechnology = Relation(
        RelationKind.USES_TECHNOLOGY, host.Reference(), software.Reference(),
        provenance=(itSource,),
    )
    ordinary, _ = current.Apply(objects=(host, software), relations=(usesTechnology,))
    ordinary = model.Save(ordinary, expected_revision=current.revision)

    roboticsRecord, roboticsSource = SaveFixtureEvidence(
        evidence, workspaceId, "synthetic.robotics-inventory", "fixture:robotics-cell",
        {"contains": [ROBOT_KEY, COMPUTE_KEY], "deployed_on": [FIRMWARE_KEY, COMPUTE_KEY]},
    )
    robot = BuildRoboticsInventoryObject(
        workspaceId, RoboticsInventoryKind.ROBOT, ROBOT_KEY, provenance=roboticsSource,
    )
    compute = BuildRoboticsInventoryObject(
        workspaceId, RoboticsInventoryKind.COMPUTE_UNIT, COMPUTE_KEY, provenance=roboticsSource,
    )
    firmware = BuildRoboticsInventoryObject(
        workspaceId, RoboticsInventoryKind.FIRMWARE, FIRMWARE_KEY, provenance=roboticsSource,
    )
    contains = BuildRoboticsInventoryRelation(
        RelationKind.CONTAINS, robot, compute, provenance=roboticsSource,
    )
    deployedOn = BuildRoboticsInventoryRelation(
        RelationKind.DEPLOYED_ON, firmware, compute, provenance=roboticsSource,
    )
    coexistence, _ = ordinary.Apply(
        objects=(robot, compute, firmware), relations=(contains, deployedOn),
    )
    model.Save(coexistence, expected_revision=ordinary.revision)
    reopened = model.Open()
    objectReferences = {item.Reference() for item in (host, software, robot, compute, firmware)}
    relationReferences = {item.Reference() for item in (usesTechnology, contains, deployedOn)}

    return {
        "workspace_id": reopened.workspace_id,
        "revision": reopened.revision,
        "objects": {item.identity.key: item.Reference() for item in reopened.Objects()
                    if item.Reference() in objectReferences},
        "relations": {item.kind.value: item.Reference() for item in reopened.relations
                      if item.Reference() in relationReferences},
        "evidence": {item.provenance.source_id: item.evidence_id
                     for item in (itRecord, roboticsRecord)},
    }


def Main() -> int:
    """Run the fixed passive example and print its saved reference receipt."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace", type=Path, help="existing synthetic workspace directory")
    options = parser.parse_args()
    print(json.dumps(Populate(options.workspace), indent=2, sort_keys=True))

    return 0


if __name__ == "__main__":
    raise SystemExit(Main())
