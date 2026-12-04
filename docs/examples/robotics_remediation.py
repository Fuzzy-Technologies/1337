# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Record an approval comparison for a fixed virtual maintenance indicator."""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path

from fuzzy1337.evidence import EvidenceIntegrityError, EvidenceProvenance, LocalEvidenceStore
from fuzzy1337.firmware_inventory import ImportFirmwareInventory
from fuzzy1337.model import (
    CanonicalModelJson,
    LocalModelStore,
    ModelProvenance,
    Observation,
    RelationKind,
)
from fuzzy1337.robotics_inventory import (
    BuildRoboticsInventoryObject,
    BuildRoboticsInventoryRelation,
    RoboticsInventoryKind,
)
from fuzzy1337.scope import (
    AuthorizationState,
    LocalScopeStore,
    ScopeAuthorization,
    ScopeSnapshot,
    Target,
    TargetKind,
)
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceConfiguration

WORKSPACE_ID = "synthetic-robotics-remediation"
OBSERVED_AT = "2026-01-01T00:00:00+00:00"
SOURCE_ID = "synthetic.robotics-remediation"
COMPUTE_KEY = "indicator-compute"
ASSET_ROLES = {
    "indicator-bench": RoboticsInventoryKind.ROBOT,
    COMPUTE_KEY: RoboticsInventoryKind.COMPUTE_UNIT,
    "bench-identity": RoboticsInventoryKind.TRUST_IDENTITY,
    "in-process-domain": RoboticsInventoryKind.MIDDLEWARE_DOMAIN,
    "maintenance-observer": RoboticsInventoryKind.MIDDLEWARE_NODE,
    "maintenance-topic": RoboticsInventoryKind.TOPIC,
    "maintenance-channel": RoboticsInventoryKind.CONTROL_CHANNEL,
    "approval-condition": RoboticsInventoryKind.SAFETY_CONTROL,
    "indicator-controller": RoboticsInventoryKind.CONTROLLER,
    "virtual-actuator": RoboticsInventoryKind.ACTUATOR,
    "virtual-indicator": RoboticsInventoryKind.PHYSICAL_COMPONENT,
}
REVIEWED_CONTROL_EDGE = (
    RelationKind.DECLARED_CONTROL, "maintenance-channel", "indicator-controller",
)
RELATIONS = (
    (RelationKind.CONTAINS, "indicator-bench", COMPUTE_KEY),
    (RelationKind.CONTAINS, "indicator-bench", "virtual-indicator"),
    (RelationKind.CONTAINS, "in-process-domain", "maintenance-observer"),
    (RelationKind.CONTAINS, "in-process-domain", "maintenance-topic"),
    (RelationKind.DEPLOYED_ON, "maintenance-observer", COMPUTE_KEY),
    (RelationKind.DECLARED_TRUST, COMPUTE_KEY, "bench-identity"),
    (RelationKind.PUBLISHES_TO, "maintenance-observer", "maintenance-topic"),
    (RelationKind.DECLARED_COMMUNICATION, "maintenance-observer", "maintenance-channel"),
    REVIEWED_CONTROL_EDGE,
    (RelationKind.DECLARED_CONTROL, "approval-condition", "indicator-controller"),
    (RelationKind.DECLARED_CONTROL, "indicator-controller", "virtual-actuator"),
    (RelationKind.DECLARED_PHYSICAL_INFLUENCE, "virtual-actuator", "virtual-indicator"),
)


@dataclass(slots=True)
class IndicatorController:
    """Apply one simulated maintenance indication to initially unlit virtual state."""

    requiresApproval: bool
    indicatorLit: bool = False

    def ReceiveMaintenanceIndication(self, *, approved: bool) -> str:
        """Apply the fixed indication only when the configured approval condition is met.

        Args:
            approved: Whether the synthetic maintenance indication was approved.

        Returns:
            Outcome at the simulated controller.
        """

        if self.requiresApproval and not approved:
            return "approval-required"

        self.indicatorLit = True

        return "applied"


def RunCase(name: str, *, requiresApproval: bool, approved: bool) -> dict[str, object]:
    """Collect one actual controller outcome and virtual state transition.

    Args:
        name: Stable case identifier in the example.
        requiresApproval: Simulated controller policy for this case.
        approved: Synthetic indication's approval flag.

    Returns:
        Case facts with the precondition and state read back after delivery.
    """

    controller = IndicatorController(requiresApproval)
    initiallyLit = controller.indicatorLit
    outcome = controller.ReceiveMaintenanceIndication(approved=approved)

    return {
        "case": name, "requires_approval": requiresApproval, "approved": approved,
        "controller_outcome": outcome, "indicator_initially_lit": initiallyLit,
        "indicator_finally_lit": controller.indicatorLit,
    }


def RunSimulation(workspaceRoot: Path) -> dict[str, object]:
    """Save the fixed model and measured comparison in a new dedicated workspace.

    Args:
        workspaceRoot: New workspace path selected for the explicitly authorized example.

    Returns:
        Saved revision, exact original evidence IDs and observation references.
    """

    manifest = CanonicalModelJson({
        "scenario": "virtual-maintenance-indicator", "version": 1,
        "execution": "in-process-simulation",
        "assets": ASSET_ROLES, "declared_relations": RELATIONS,
    })
    target = Target(TargetKind.ARTIFACT, "manifest-sha256:" + hashlib.sha256(manifest).hexdigest())
    workspaces = LocalWorkspaceStore(workspaceRoot)
    workspace = workspaces.Create(WorkspaceConfiguration("Virtual maintenance indicator"),
                                  WORKSPACE_ID)
    scope = LocalScopeStore(workspaceRoot).Create(ScopeSnapshot(
        "indicator-simulation", workspace.workspace_id,
        authorization=ScopeAuthorization(AuthorizationState.GRANTED, "operator:local-example",
                                         "selection:authorize-synthetic"),
        targets=(target,), allow=(target,),
    ))

    if not scope.Check(target, at=datetime.fromisoformat(OBSERVED_AT)).Allowed():
        raise ValueError("The selected simulation artifact is outside the saved scope")

    baseline = RunCase("baseline", requiresApproval=False, approved=False)
    remediated = RunCase("approval-required", requiresApproval=True, approved=False)
    control = RunCase("approved-control", requiresApproval=True, approved=True)
    cases = (baseline, remediated, control)
    healthy = control["controller_outcome"] == "applied" and control["indicator_finally_lit"]

    if not healthy:
        raise RuntimeError("The approved simulation case failed its health check")

    source = EvidenceProvenance(
        workspace.workspace_id, scope.Reference(), SOURCE_ID, "1", None, OBSERVED_AT, OBSERVED_AT,
    )
    evidence = LocalEvidenceStore(workspaceRoot / "evidence")
    definition = evidence.Put(manifest, "synthetic-manifest", "application/json", source)
    trace = evidence.Put(CanonicalModelJson({
        "schema_version": 1, "manifest_sha256": definition.reference.sha256,
        "approved_control_health": "passed", "cases": cases,
    }), "synthetic-indicator-trace", "application/json", source)
    firmware = ImportFirmwareInventory(workspaceRoot, CanonicalModelJson({
        "schema_version": 1, "workspace_id": workspace.workspace_id,
        "source_id": "synthetic.indicator-firmware", "source_version": "1",
        "scope_reference": scope.Reference(), "observed_at": OBSERVED_AT,
        "build_artifact": {
            "key": "indicator-build",
            "declared_sha256": hashlib.sha256(b"indicator build").hexdigest(),
        },
        "firmware": {
            "key": "indicator-firmware", "version": "1",
            "declared_sha256": hashlib.sha256(b"indicator firmware").hexdigest(),
        },
        "deployments": [{"compute_unit_key": COMPUTE_KEY}],
    }))

    provenance = ModelProvenance(
        SOURCE_ID, definition.evidence_id, OBSERVED_AT, scope.Reference(), target.Reference(), "1",
        (definition.reference,),
    )
    assets = {key: BuildRoboticsInventoryObject(
        workspace.workspace_id, role, key, provenance=provenance,
    ) for key, role in ASSET_ROLES.items()}
    relations = {row: BuildRoboticsInventoryRelation(
        row[0], assets[row[1]], assets[row[2]], provenance=provenance,
    ) for row in RELATIONS}
    controlReference = relations[REVIEWED_CONTROL_EDGE].Reference()
    effectReference = assets["virtual-indicator"].Reference()
    traceProvenance = replace(provenance, run_reference=trace.evidence_id,
                              evidence_references=(definition.reference, trace.reference))
    observations = tuple(Observation(
        "synthetic-indicator-case", controlReference,
        {**case, "physical_component_reference": effectReference}, traceProvenance,
    ) for case in cases)
    records = (definition, trace, firmware.evidence)

    for record in records:
        if evidence.Get(record.evidence_id) != record:
            raise EvidenceIntegrityError("Simulation evidence could not be verified")

    model = LocalModelStore(workspaceRoot)
    current = model.Open()
    proposed, _ = current.Apply(objects=tuple(assets.values()), relations=tuple(relations.values()),
                                observations=observations)
    model.Save(proposed, expected_revision=current.revision)
    workspaces.Save(replace(
        workspace, scope_references=(scope.Reference(),),
        evidence_references=tuple(record.reference for record in records),
        evidence_record_references=tuple(record.evidence_id for record in records),
    ))

    return {
        "workspace_id": workspace.workspace_id, "model_revision": model.Open().revision,
        "scope_reference": scope.Reference(), "control_reference": controlReference,
        "physical_component_reference": effectReference,
        "observations": {
            str(case["case"]): item.Reference()
            for case, item in zip(cases, observations, strict=True)
        },
        "evidence": {record.reference.role: record.evidence_id for record in records},
    }


def Main() -> int:
    """Run the explicitly selected simulation and print the saved comparison receipt."""

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("workspace", type=Path, help="new workspace dedicated to this simulation")
    parser.add_argument("--authorize-synthetic", required=True, action="store_true",
                        help="authorize the fixed virtual indicator simulation")
    options = parser.parse_args()

    try:
        receipt = RunSimulation(options.workspace)

    except (OSError, ValueError, RuntimeError) as error:
        parser.error(str(error))

    print(json.dumps(receipt, sort_keys=True, indent=2))

    return 0


if __name__ == "__main__":
    raise SystemExit(Main())
