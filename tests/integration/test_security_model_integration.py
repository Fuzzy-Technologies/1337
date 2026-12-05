# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Real SDK, evidence, workspace, and model persistence integration using local synthetic data."""

from __future__ import annotations

import hashlib
import json
import os
import runpy
import shutil
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime
from io import StringIO
from itertools import product
from pathlib import Path
from threading import Barrier
from typing import NoReturn

import pytest
from jsonschema import Draft202012Validator

from fuzzy1337.adapters import (
    AdapterExecution,
    AdapterInvocation,
    AdapterReport,
    AdapterRequest,
    AdapterResult,
    EvidenceReference,
    ExecutionState,
    ImpactLevel,
    NormalizedFinding,
    NormalizedObservation,
    ObjectEnrichment,
    RelationEnrichment,
)
from fuzzy1337.evidence import EvidenceIntegrityError, EvidenceProvenance, LocalEvidenceStore
from fuzzy1337.firmware_inventory import ImportFirmwareInventory
from fuzzy1337.lenses import LENS_CATALOG, LensQuery
from fuzzy1337.model import (
    LocalModelStore,
    ModelProvenance,
    ModelState,
    ObjectIdentity,
    ObjectKind,
    Observation,
    Relation,
    RelationKind,
    SecurityObject,
)
from fuzzy1337.reachability import (
    ProjectReachability,
    ReachabilityModelVersion,
    ReachabilityState,
    ReadReachabilityClaims,
)
from fuzzy1337.report_commands import RunReportCommands
from fuzzy1337.robotics_inventory import (
    BuildRoboticsInventoryObject,
    BuildRoboticsInventoryRelation,
    RoboticsInventoryKind,
)
from fuzzy1337.scope import LocalScopeStore, TargetKind
from fuzzy1337.workspace import (
    LocalWorkspaceStore,
    WorkspaceBusyError,
    WorkspaceConfiguration,
    WorkspaceConflictError,
)
from tests.contract.test_attack_path_scenario import IndexById, LoadJson
from tests.contract.test_lenses_contract import SCHEMA

ROBOTICS_EXAMPLE = Path(__file__).resolve().parents[2] / "docs/examples/robotics_inventory.py"
ROBOTICS_REMEDIATION = ROBOTICS_EXAMPLE.with_name("robotics_remediation.py")
REMEDIATION_ORACLE = (Path(__file__).parents[1] / "contract" / "fixtures"
                      / "robotics.remediation.v1.json")
FIRMWARE_WORKSPACE_ID = "synthetic-firmware"
FIRMWARE_OBSERVED_AT = "2026-01-01T00:00:00Z"
FIRMWARE_SCOPE_REFERENCE = "scope:synthetic-inventory"
FIRMWARE_SOURCE_ID = "synthetic.firmware-inventory"
FIRMWARE_SOURCE_VERSION = "synthetic-export-v1"
FIRMWARE_DECLARED_DIGEST = "ab" * 32
FIRMWARE_BUILD_DIGEST = "cd" * 32
ROBOTICS_PROFILE_FIXTURE = (
    Path(__file__).parents[1] / "contract" / "fixtures" / "robotics.inventory.v1.json"
)
ROBOTICS_PROFILE = json.loads(ROBOTICS_PROFILE_FIXTURE.read_bytes())
PROFILE_TEST_DIGEST = "a" * 64
ROBOTICS_PROFILE_PROVENANCE = ModelProvenance(
    "offline-inventory", "record:inventory", "2026-01-01T00:00:00Z", "scope:synthetic",
    "target:synthetic", evidence_references=(
        EvidenceReference("inventory", f"blobs/sha256/{PROFILE_TEST_DIGEST}", PROFILE_TEST_DIGEST,
                          "application/json", 2),
    ),
)


def Context(tmp_path: Path, outcome: ExecutionState = ExecutionState.SUCCEEDED):
    """Create real evidence and SDK envelopes while never invoking a scanner or external target."""

    root = tmp_path / "workspace"
    LocalWorkspaceStore(root).Create(WorkspaceConfiguration("Synthetic integration"), "synthetic")
    store = LocalModelStore(root)
    initial = store.Create()
    targetReference = "target:" + "a" * 64
    execution = AdapterExecution(outcome, 0 if outcome is ExecutionState.SUCCEEDED else 2, 0.1)
    evidence = LocalEvidenceStore(root / "evidence").Put(
        b'<synthetic><host address="127.0.0.1"/></synthetic>', "stdout", "application/xml",
        EvidenceProvenance(
            "synthetic", "scope:local", "synthetic-adapter", "1", "fixture-1",
            "2026-10-05T20:00:00+00:00", "2026-10-05T20:00:01+00:00", execution=execution,
        ),
    )
    invocation = AdapterInvocation(
        "synthetic-adapter",
        AdapterRequest("network-discovery", targetReference, ImpactLevel.SAFE),
        ("synthetic-provider", "127.0.0.1"), 5, "fixture-1",
    )
    report = AdapterReport(invocation, execution, (evidence.reference,))
    portReference = targetReference + ":tcp:443"
    serviceReference = portReference + ":service"
    result = AdapterResult(
        report,
        observations=(NormalizedObservation("host-state", targetReference, {"state": "up"}),),
        findings=(NormalizedFinding("synthetic", targetReference, "Future finding owner"),),
        object_enrichments=(
            ObjectEnrichment("host", targetReference, {"address": "127.0.0.1", "state": "up"}),
            ObjectEnrichment("port", portReference, {"protocol": "tcp", "number": 443}),
            ObjectEnrichment("service", serviceReference, {"name": "https"}),
        ),
        relation_enrichments=(
            RelationEnrichment("has-port", targetReference, portReference),
            RelationEnrichment("hosts-service", portReference, serviceReference),
        ),
    )
    bindings = {
        targetReference: ObjectIdentity("synthetic", ObjectKind.HOST, "127.0.0.1"),
        portReference: ObjectIdentity("synthetic", ObjectKind.PORT, "host:127.0.0.1/tcp/443"),
        serviceReference: ObjectIdentity(
            "synthetic", ObjectKind.SERVICE, "host:127.0.0.1/tcp/443",
        ),
    }
    provenance = ModelProvenance(
        "synthetic-adapter", evidence.evidence_id, "2026-10-05T20:00:01+00:00",
        "scope:local", targetReference, "fixture-1", (evidence.reference,), execution,
    )

    return store, initial, result, bindings, provenance


def test_OfflineShowcaseCriticalAssetRoundTrip(tmp_path: Path):
    """Retain the canonical fixture's critical Asset as a local seed declaration."""

    assetAlias = "asset.business-event"
    expectedAttributes = {
        "type": "business-event-store", "name": "Business Event", "zone_id": "zone.data",
        "critical": True, "provenance": "seeded",
    }
    expectedReference = (
        "object:fdbda883088d0de45b40ee85fb9bb444ef34c9e179fd0ba2f34c06c7bd77ec4d"
    )
    oracle = LoadJson("oracle.v1.json")
    scenario = LoadJson("scenario.v1.json")
    attributes = dict(IndexById(scenario["assets"])[assetAlias])
    assert assetAlias in oracle["canonical_path"]["node_ids"], "Oracle lost the critical Asset"

    # The test alone binds the fixture alias to an opaque Asset key in this workspace.
    assetKey = attributes.pop("id")
    assert attributes == expectedAttributes and attributes["critical"] is True, (
        "Scenario changed the seeded critical Asset declaration"
    )
    root = tmp_path / "workspace"
    workspace = LocalWorkspaceStore(root).Create(
        WorkspaceConfiguration("Showcase critical Asset"), "showcase-asset",
    )
    store = LocalModelStore(root)
    initial = store.Create()
    identity = ObjectIdentity(workspace.workspace_id, ObjectKind.ASSET, assetKey)
    seeded = ModelProvenance(
        "attack-path-mini-seed", "fixture:attack-path-mini/scenario.v1.json",
        "2026-10-11T00:00:00Z", "scope:fixture", identity.Reference(),
    )
    proposed, delta = initial.Apply(objects=(SecurityObject(identity, attributes, (seeded,)),))
    saved = store.Save(proposed, expected_revision=delta.previous_revision)
    reopened = LocalModelStore(root).Open()

    assert reopened == saved and reopened.revision == 1, "Saved Asset did not round-trip"
    assert reopened.workspace_id == "showcase-asset", "Asset was reopened in the wrong workspace"
    asset, = reopened.Objects(ObjectKind.ASSET)
    assert asset.Reference() == expectedReference, "Persisted Asset has the wrong canonical ID"
    assert asset.attributes == expectedAttributes and asset.attributes["critical"] is True, (
        "Persisted Asset changed the seeded critical declaration"
    )
    assert asset.provenance == (seeded,), "Persisted Asset lost its fixture attribution"
    update, = reopened.observations
    assert update.kind == "object-update" and update.subject_reference == expectedReference, (
        "History must describe the seeded Asset update"
    )
    assert update.attributes == expectedAttributes and update.attributes["critical"] is True, (
        "Asset history lost the seeded attributes"
    )
    assert update.provenance == seeded, "Asset history lost its seeded fixture attribution"
    assert update.provenance.evidence_references == () and update.provenance.execution is None, (
        "Seeded Asset update was promoted to acquisition evidence"
    )


@pytest.mark.parametrize("outcome", [ExecutionState.SUCCEEDED, ExecutionState.FAILED])
def test_AdapterEvidenceAndPortableModelRoundTrip(tmp_path, outcome):
    """Existing SDK output updates one attributable model and survives a complete workspace move."""

    store, initial, result, bindings, provenance = Context(tmp_path, outcome)
    workspaceBytes = (store.root / "workspace.json").read_bytes()
    state, delta = initial.ApplyAdapterResult(result, bindings, provenance)
    store.Save(state, expected_revision=0)
    replayed, noOp = store.Open().ApplyAdapterResult(result, bindings, provenance)
    originalBytes = (store.root / "state" / "model" / "model.json").read_bytes()
    movedRoot = tmp_path / "moved-workspace"
    shutil.move(str(store.root), movedRoot)
    reopened = LocalModelStore(movedRoot).Open()

    assert len(state.objects) == 3 and len(state.relations) == 2, (
        "SDK enrichments did not populate typed host, port, service, and relation records"
    )
    assert state == replayed == reopened and noOp.created == noOp.updated == (), (
        "Exact adapter replay or workspace relocation changed the authoritative model"
    )
    assert delta.previous_revision == 0 and delta.revision == 1, (
        "SDK batch did not produce exactly one incremental revision transition"
    )
    assert (movedRoot / "workspace.json").read_bytes() == workspaceBytes, (
        "Model publication unexpectedly changed authoritative workspace metadata"
    )
    assert (movedRoot / "state" / "model" / "model.json").read_bytes() == originalBytes, (
        "Relocation changed portable model snapshot bytes"
    )
    assert LocalEvidenceStore(movedRoot / "evidence").Read(provenance.evidence_references[0]) == (
        b'<synthetic><host address="127.0.0.1"/></synthetic>'
    ), "Model provenance lost the portable verified raw evidence reference"
    assert all(item.provenance.execution.state is outcome for item in reopened.observations), (
        "Adapter model ingestion changed failed acquisition attribution into success"
    )
    assert result.findings[0].summary == "Future finding owner", (
        "Model ingestion modified findings belonging to the future finding subsystem"
    )


@pytest.mark.parametrize("field,value", [
    ("source_id", "other-adapter"), ("target_reference", "target:other"),
    ("provider_version", "another-version"), ("evidence_references", ()),
    ("execution", None),
])
def test_AdapterBoundaryRejectsMismatchedAttribution(tmp_path, field, value):
    """Caller attribution must match the executor-owned adapter, target, version, and evidence."""

    _, initial, result, bindings, provenance = Context(tmp_path)

    with pytest.raises(ValueError, match="provenance"):
        initial.ApplyAdapterResult(result, bindings, replace(provenance, **{field: value}))

    assert initial == ModelState("synthetic"), "Rejected attribution mutated the original model"


@pytest.mark.parametrize("mutation", [
    "missing-binding", "foreign-binding", "unknown-object-kind", "mismatched-kind",
    "unknown-relation-kind", "untyped-object", "untyped-observation", "untyped-relation",
    "untyped-report", "untyped-bindings", "untyped-provenance", "untyped-result",
])
def test_AdapterBoundaryRejectsUnsupportedOrUnresolvedEnvelopes(tmp_path, mutation):
    """Only explicitly mapped supported first-party identities can consume normalized SDK output."""

    _, initial, result, bindings, provenance = Context(tmp_path)
    hostReference = result.report.invocation.request.target_reference

    if mutation == "missing-binding":
        del bindings[hostReference]

    elif mutation == "foreign-binding":
        bindings[hostReference] = replace(bindings[hostReference], workspace_id="other")

    elif mutation == "unknown-object-kind":
        result = replace(result, object_enrichments=(
            ObjectEnrichment("provider-owned-host", hostReference),
        ))

    elif mutation == "mismatched-kind":
        result = replace(result, object_enrichments=(ObjectEnrichment("asset", hostReference),))

    elif mutation == "unknown-relation-kind":
        result = replace(result, relation_enrichments=(
            RelationEnrichment("unknown-edge", hostReference, hostReference),
        ))

    elif mutation == "untyped-object":
        object.__setattr__(result, "object_enrichments", ({},))

    elif mutation == "untyped-observation":
        object.__setattr__(result, "observations", ({},))

    elif mutation == "untyped-relation":
        object.__setattr__(result, "relation_enrichments", ({},))

    elif mutation == "untyped-report":
        # Ordinary SDK construction now refuses this; the consumer must still reject forged DTOs.
        object.__setattr__(result, "report", {})

    elif mutation == "untyped-bindings":
        bindings = []

    elif mutation == "untyped-provenance":
        provenance = {}

    else:
        result = {}

    with pytest.raises(ValueError):
        initial.ApplyAdapterResult(result, bindings, provenance)


@pytest.mark.parametrize("field", ["identity", "provenance", "kind", "source", "observation"])
def test_EntityConstructorsRejectUntypedOwnershipAndReferences(tmp_path, field):
    """Typed records reject malformed ownership and relation references before updates."""

    _, _, _, bindings, provenance = Context(tmp_path)
    identity = next(iter(bindings.values()))

    if field == "identity":
        with pytest.raises(ValueError):
            SecurityObject({}, {}, (provenance,))

    elif field == "provenance":
        with pytest.raises(ValueError):
            SecurityObject(identity, {}, ())

    elif field == "kind":
        with pytest.raises(ValueError):
            Relation("contains", identity.Reference(), identity.Reference(), {}, (provenance,))

    elif field == "source":
        with pytest.raises(ValueError):
            Relation(RelationKind.CONTAINS, "relation:" + "a" * 64,
                     identity.Reference(), {}, (provenance,))

    else:
        with pytest.raises(ValueError):
            Observation("native", identity.Reference(), {}, {})


def test_CooperatingModelWritersCannotLoseUpdates(tmp_path):
    """Independent stores race from one revision and permit only one complete publication."""

    store, initial, _, bindings, provenance = Context(tmp_path)
    barrier = Barrier(2)
    proposals = [initial.Apply(objects=(SecurityObject(
        identity, {"writer": index}, (provenance,),
    ),))[0] for index, identity in enumerate(list(bindings.values())[:2])]

    def Publish(state):
        """Race one real model save and expose accepted or explicitly denied writer ownership."""

        barrier.wait(timeout=5)

        try:
            return LocalModelStore(store.root).Save(state, expected_revision=0)

        except (WorkspaceBusyError, WorkspaceConflictError) as error:
            return error

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(Publish, proposals))

    assert sum(isinstance(outcome, ModelState) for outcome in outcomes) == 1, (
        "Competing writers both committed from one expected revision"
    )
    assert store.Open() in proposals, "Concurrent publication produced a partial or mixed snapshot"
    assert not (store.root / "state" / "model" / ".write-lock").exists(), (
        "Cooperating writers leaked the namespace ownership lock"
    )


def test_HardLinkedAuthoritativeRecordIsRejected(tmp_path):
    """An authoritative document cannot alias another file outside its owned namespace."""

    store, _, _, _, _ = Context(tmp_path)
    document = store.root / "state" / "model" / "model.json"
    outside = tmp_path / "unrelated-model.json"

    try:
        os.link(document, outside)

    except OSError:
        pytest.skip("Test platform does not permit creating hard links")

    with pytest.raises(ValueError, match="hard linked"):
        store.Open()


def test_AbsentRebuildableDirectoriesDoNotAffectModelOpening(tmp_path):
    """Canonical model data remains usable when disposable cache/index directories disappear."""

    store, initial, _, _, _ = Context(tmp_path)
    (store.root / "cache").rmdir()
    (store.root / "indexes").rmdir()

    assert store.Open() == initial, "Model opening incorrectly required disposable cache or indexes"


def test_ProviderReferenceChangesNeverCreateAnotherAuthoritativeObjectModel(tmp_path):
    """Providers with different references enrich the same attributed logical objects."""

    _, initial, firstResult, firstBindings, firstProvenance = Context(tmp_path)
    state, _ = initial.ApplyAdapterResult(firstResult, firstBindings, firstProvenance)
    rewritten = {reference: "other-provider:" + reference for reference in firstBindings}
    secondResult = replace(
        firstResult,
        report=replace(firstResult.report, invocation=replace(
            firstResult.report.invocation, adapter_id="other-provider",
            provider_version="fixture-2",
        )),
        observations=tuple(replace(item, subject_reference=rewritten[item.subject_reference])
                           for item in firstResult.observations),
        object_enrichments=tuple(replace(item, object_reference=rewritten[item.object_reference])
                                for item in firstResult.object_enrichments),
        relation_enrichments=tuple(replace(
            item, source_reference=rewritten[item.source_reference],
            target_reference=rewritten[item.target_reference],
        ) for item in firstResult.relation_enrichments),
    )
    secondBindings = {rewritten[key]: identity for key, identity in firstBindings.items()}
    secondProvenance = replace(firstProvenance, source_id="other-provider",
                                run_reference="run:second-provider", provider_version="fixture-2")
    enriched, _ = state.ApplyAdapterResult(secondResult, secondBindings, secondProvenance)

    assert [item.Reference() for item in enriched.objects] == [
        item.Reference() for item in state.objects
    ], "Provider-specific reference spelling created different authoritative object identities"
    assert [item.Reference() for item in enriched.relations] == [
        item.Reference() for item in state.relations
    ], "Provider-specific reference spelling created different authoritative edge identities"
    assert all({source.source_id for source in item.provenance} == {
        "synthetic-adapter", "other-provider",
    } for item in enriched.objects), "Second provider enrichment lost one provider's attribution"


def RunRoboticsExample(
    workspace: Path, monkeypatch: pytest.MonkeyPatch, *, expectedExit: int = 0,
    script: Path = ROBOTICS_EXAMPLE, flags: tuple[str, ...] = (),
) -> None:
    """Use the documented script entry point with live transport and process tripwires."""

    def Refuse(*args: object, **kwargs: object) -> NoReturn:
        """Fail if the synthetic example attempts live communication or command execution."""

        raise AssertionError("Synthetic inventory example attempted live execution or transport")

    with monkeypatch.context() as guard:
        guard.setattr(sys, "argv", [str(script), str(workspace), *flags])
        guard.setattr(socket, "socket", Refuse)
        guard.setattr(socket, "create_connection", Refuse)
        guard.setattr(socket, "getaddrinfo", Refuse)
        guard.setattr(subprocess, "Popen", Refuse)
        guard.setattr(os, "system", Refuse)

        with pytest.raises(SystemExit) as result:
            runpy.run_path(str(script), run_name="__main__")

    assert result.value.code == expectedExit, "The example entry point returned the wrong status"


def test_RoboticsRemediationExampleRetainsResettableComparison(tmp_path, monkeypatch, capsys):
    """Export measured indicator cases and their originals from the shared reopened model."""

    workspace = tmp_path / "simulation"
    reset = tmp_path / "reset"
    receipts = []

    for selected in (workspace, reset):
        RunRoboticsExample(selected, monkeypatch, script=ROBOTICS_REMEDIATION,
                           flags=("--authorize-synthetic",))
        receipts.append(json.loads(capsys.readouterr().out))

    receipt, resetReceipt = receipts
    assert receipt == resetReceipt, "Fresh runs must retain the same canonical comparison"

    evidence = LocalEvidenceStore(workspace / "evidence")
    definition = evidence.Get(receipt["evidence"]["synthetic-manifest"])
    trace = evidence.Get(receipt["evidence"]["synthetic-indicator-trace"])
    sourceDocument = json.loads(evidence.Read(trace.reference))
    oracle = json.loads(REMEDIATION_ORACLE.read_bytes())
    assert sourceDocument["manifest_sha256"] == definition.reference.sha256, (
        "The simulator trace must name its exact original scenario manifest"
    )
    assert sourceDocument["schema_version"] == oracle["schema_version"], (
        "The source evidence must retain a versioned simulator comparison"
    )
    assert sourceDocument["approved_control_health"] == "passed", (
        "The approved indication must remain healthy after enabling the review condition"
    )
    assert sourceDocument["cases"] == oracle["cases"], (
        "The simulated transition must match the independent before/after and control oracle"
    )

    scope = LocalScopeStore(workspace).Open("indicator-simulation")
    assert scope.Reference() == receipt["scope_reference"] and len(scope.targets) == 1, (
        "The report must name the saved scope for exactly one synthetic target"
    )
    target = scope.targets[0]
    assert target.kind is TargetKind.ARTIFACT and target.value == (
        "manifest-sha256:" + definition.reference.sha256
    ), "Only the retained synthetic manifest is authorized by the scenario scope"
    assert scope.Check(target, at=datetime.fromisoformat(trace.provenance.finished_at)).Allowed(), (
        "The recorded local scope must permit the exact original fixture"
    )

    state = LocalModelStore(workspace).Open()
    assert state == LocalModelStore(reset).Open(), "Fresh runs changed the saved model"
    assets = {item.Reference(): item.identity.key for item in state.objects}
    relations = {(edge.kind.value, assets[edge.source_reference], assets[edge.target_reference])
                 for edge in state.relations}
    assert relations >= {tuple(item) for item in oracle["expected_relations"]}, (
        "Software build, deployment, communication, control or virtual effect evidence was lost"
    )
    assert all(edge.provenance[0].evidence_references for edge in state.relations), (
        "Each saved link must retain original source evidence"
    )
    assert all(asset.identity.kind is not ObjectKind.FINDING for asset in state.objects), (
        "Virtual indication must not be reported as a security finding"
    )

    observations = {item.Reference(): item for item in state.observations}
    for case in oracle["cases"]:
        observed = observations[receipt["observations"][case["case"]]]
        assert observed.kind == "synthetic-indicator-case", "Expected a simulator observation"
        assert observed.subject_reference == receipt["control_reference"], (
            "All measured cases must retain the same declared model relationship"
        )
        assert observed.attributes == {
            **case, "physical_component_reference": receipt["physical_component_reference"],
        }, "The model must retain the original measured outcome and virtual effect"
        assert set(observed.provenance.evidence_references) == {
            definition.reference, trace.reference,
        }, "The observation must retain both its definition and original trace"

    query = LensQuery(object_kinds=(ObjectKind.ASSET,), require_provenance=True)
    for lens in LENS_CATALOG:
        view = lens.Project(state, query)
        assert receipt["control_reference"] in view["relation_references"], (
            f"{lens.identifier} lost the shared control edge"
        )
        assert set(receipt["observations"].values()) <= set(view["observation_references"]), (
            f"{lens.identifier} lost measured cases from the shared observation history"
        )

    for selected in (workspace, reset):
        destination = tmp_path / (selected.name + ".json")
        output = StringIO()
        assert RunReportCommands(("export", str(selected), "--format", "json", "--output",
                                  str(destination)), output, json_output=True) == 0, (
            "The ordinary report command must publish the verified snapshot"
        )
        assert json.loads(output.getvalue())["verified_retained_acquisitions"] == 3, (
            "The report must verify all three retained originals"
        )

    assert (tmp_path / "simulation.json").read_bytes() == (tmp_path / "reset.json").read_bytes(), (
        "Exporting the same fixed scenario from a fresh workspace must be deterministic"
    )


def test_RoboticsRemediationExampleRequiresSelectionAndNewWorkspace(tmp_path, monkeypatch, capsys):
    """The simulator must require explicit selection and preserve existing directories."""

    selected = tmp_path / "workspace"

    for flags in ((), ("--authorize-syn",)):
        RunRoboticsExample(selected, monkeypatch, script=ROBOTICS_REMEDIATION,
                           flags=flags, expectedExit=2)
        unselected = capsys.readouterr()
        assert not selected.exists() and not unselected.out, "An unselected example must not start"

    selected.mkdir()
    sentinel = selected / "existing.txt"
    sentinel.write_bytes(b"existing workspace marker")
    RunRoboticsExample(selected, monkeypatch, script=ROBOTICS_REMEDIATION,
                       flags=("--authorize-synthetic",), expectedExit=2)
    refusal = capsys.readouterr()
    assert not refusal.out and tuple(selected.iterdir()) == (sentinel,), (
        "An occupied path must retain its original contents and publish no success receipt"
    )
    assert sentinel.read_bytes() == b"existing workspace marker", "Existing bytes must not change"


def test_RoboticsExamplePreservesOrdinaryInventoryAndEvidenceAcrossRelocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify same-store coexistence, typed edges, source bytes and exact replay after moving."""

    workspace = tmp_path / "workspace"
    workspaceId = "synthetic-coexistence"
    metadata = LocalWorkspaceStore(workspace).Create(
        WorkspaceConfiguration("Synthetic coexistence"), workspaceId,
    )
    model = LocalModelStore(workspace)
    empty = model.Create()
    priorSource = ModelProvenance(
        "synthetic.previous-inventory", "run:previous-software", "2026-01-01T00:00:00Z",
        "scope:synthetic-inventory", "fixture:previous-software",
    )
    existing = SecurityObject(
        ObjectIdentity(workspaceId, ObjectKind.TECHNOLOGY, "already-saved"),
        {"label": "Previously saved ordinary software"}, (priorSource,),
    )
    seeded, _ = empty.Apply(objects=(existing,))
    model.Save(seeded, expected_revision=empty.revision)
    RunRoboticsExample(workspace, monkeypatch)
    receipt = json.loads(capsys.readouterr().out)
    saved = model.Open()

    assert LocalWorkspaceStore(workspace).Open() == metadata, "Sample changed workspace metadata"
    assert existing in saved.Objects(ObjectKind.TECHNOLOGY), "Sample lost prior ordinary software"
    assert all(item in saved.observations for item in seeded.observations), (
        "Sample discarded existing ordinary inventory history"
    )
    assert receipt["workspace_id"] == workspaceId and receipt["revision"] == saved.revision == 3, (
        "Receipt lost the workspace identity or the two independent model transitions"
    )
    keys = {
        "192.0.2.10": ObjectKind.HOST,
        "example-inventory-agent": ObjectKind.TECHNOLOGY,
        "robotics/robot/example-robot": ObjectKind.ASSET,
        "robotics/compute-unit/example-compute-unit": ObjectKind.ASSET,
        "robotics/firmware/example-firmware": ObjectKind.ASSET,
    }
    references = {key: ObjectIdentity(workspaceId, kind, key).Reference()
                  for key, kind in keys.items()}
    assert receipt["objects"] == references, "Sample object identities changed or collided"
    stored = {item.Reference(): item for item in saved.Objects()}
    assert set(stored) == {*references.values(), existing.Reference()}, (
        "Canonical model did not retain both inventories and the existing record"
    )
    relations = {item.kind: item for item in saved.relations}
    assert len(saved.relations) == 3 and set(relations) == {
        RelationKind.USES_TECHNOLOGY, RelationKind.CONTAINS, RelationKind.DEPLOYED_ON,
    }, "Stored inventory acquired unexpected relation types"
    computeKey = "robotics/compute-unit/example-compute-unit"
    expectedEndpoints = {
        RelationKind.USES_TECHNOLOGY: ("192.0.2.10", "example-inventory-agent"),
        RelationKind.CONTAINS: ("robotics/robot/example-robot", computeKey),
        RelationKind.DEPLOYED_ON: ("robotics/firmware/example-firmware", computeKey),
    }

    for kind, (sourceKey, targetKey) in expectedEndpoints.items():
        relation = relations[kind]
        assert (relation.source_reference, relation.target_reference) == (
            references[sourceKey], references[targetKey],
        ), "A stored typed edge was reversed or had the wrong endpoint"

    assert receipt["relations"] == {item.kind.value: item.Reference()
                                    for item in saved.relations}, "Receipt lost stored relations"

    query = LensQuery(
        object_kinds=(ObjectKind.ASSET,),
        relation_kinds=(RelationKind.CONTAINS, RelationKind.DEPLOYED_ON),
        attributes_match={"domain_profile": "robotics"},
    )
    expectedRoboticsObjects = {
        ref for key, ref in references.items() if key.startswith("robotics/")
    }
    expectedRoboticsRelations = {
        relations[RelationKind.CONTAINS].Reference(),
        relations[RelationKind.DEPLOYED_ON].Reference(),
    }

    for lens in LENS_CATALOG:
        roboticsView = lens.Project(saved, query)
        assert set(roboticsView["object_references"]) == expectedRoboticsObjects, (
            f"{lens.identifier} did not select the typed robotics assets"
        )
        assert set(roboticsView["relation_references"]) == expectedRoboticsRelations, (
            f"{lens.identifier} did not expose both passive inventory relations"
        )

    relocated = tmp_path / "relocated"
    workspace.rename(relocated)
    reopened = LocalModelStore(relocated).Open()
    assert reopened == saved, "Workspace round trip changed inventory, identity or attribution"
    evidence = LocalEvidenceStore(relocated / "evidence")
    documents = {
        "synthetic.it-inventory": (
            b'{"host":"192.0.2.10","uses_technology":"example-inventory-agent"}'
        ),
        "synthetic.robotics-inventory": (
            b'{"contains":["example-robot","example-compute-unit"],'
            b'"deployed_on":["example-firmware","example-compute-unit"]}'
        ),
    }
    assert set(receipt["evidence"]) == set(documents), "Both immutable source records must be saved"
    itSubjects = {references["192.0.2.10"], references["example-inventory-agent"],
                  relations[RelationKind.USES_TECHNOLOGY].Reference()}
    roboticsSubjects = (set(references.values()) | set(receipt["relations"].values())) - itSubjects
    entities = {item.Reference(): item for item in (*reopened.objects, *reopened.relations)}

    for sourceId, subjects in (("synthetic.it-inventory", itSubjects),
                               ("synthetic.robotics-inventory", roboticsSubjects)):
        record = evidence.Get(receipt["evidence"][sourceId])
        assert record.provenance.workspace_id == workspaceId, "Evidence lost its owning workspace"
        assert record.provenance.source_id == sourceId, "Evidence lost original source attribution"
        assert evidence.Read(record.reference) == documents[sourceId], "Original bytes changed"
        observations = [item for item in reopened.observations
                        if item.provenance.source_id == sourceId]
        assert {item.subject_reference for item in observations} == subjects, (
            "Attributed observations were lost or incorrectly shared across inventory sources"
        )
        assert all(
            item.provenance.evidence_references == (record.reference,)
            and entities[item.subject_reference].provenance == (item.provenance,)
            for item in observations
        ), "Entity and observation attribution must agree on their original evidence"

    before = {path.relative_to(relocated): path.read_bytes()
              for path in relocated.rglob("*") if path.is_file()}
    RunRoboticsExample(relocated, monkeypatch)
    assert json.loads(capsys.readouterr().out) == receipt, "Relocated exact replay changed receipts"
    assert {path.relative_to(relocated): path.read_bytes()
            for path in relocated.rglob("*") if path.is_file()} == before, (
        "Exact replay changed authoritative workspace, model or evidence bytes"
    )


@pytest.mark.parametrize(("kind", "key"), [
    (ObjectKind.HOST, "192.0.2.10"),
    (ObjectKind.ASSET, "robotics/robot/example-robot"),
])
def test_RoboticsExampleRefusesOccupiedFixtureIdentityBeforeWriting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    kind: ObjectKind, key: str,
) -> None:
    """Ordinary or robotics key conflicts preserve all model and evidence bytes."""

    workspace = tmp_path / "occupied"
    workspaceId = "occupied-fixture-key"
    LocalWorkspaceStore(workspace).Create(WorkspaceConfiguration("Synthetic conflict"), workspaceId)
    model = LocalModelStore(workspace)
    empty = model.Create()
    identity = ObjectIdentity(workspaceId, kind, key)
    origin = ModelProvenance(
        "synthetic.previous-inventory", "run:previous-source", "2026-01-01T00:00:00Z",
        "scope:synthetic-inventory", identity.Reference(),
    )
    existing = SecurityObject(identity, {"label": "Prior record using the fixture key"}, (origin,))
    seeded, _ = empty.Apply(objects=(existing,))
    saved = model.Save(seeded, expected_revision=empty.revision)
    before = {path.relative_to(workspace): path.read_bytes()
              for path in workspace.rglob("*") if path.is_file()}
    RunRoboticsExample(workspace, monkeypatch, expectedExit=2)
    captured = capsys.readouterr()

    assert identity.Reference() in captured.err and not captured.out, (
        "A collision must report its reference without a success receipt"
    )
    assert model.Open() == saved, "Refused example changed the authoritative model"
    assert {path.relative_to(workspace): path.read_bytes()
            for path in workspace.rglob("*") if path.is_file()} == before, (
        "Refused example published evidence or changed workspace files"
    )


def CreateFirmwareWorkspace(root: Path) -> None:
    """Initialize the real workspace and canonical model owners."""

    LocalWorkspaceStore(root).Create(
        WorkspaceConfiguration("Synthetic firmware"), FIRMWARE_WORKSPACE_ID,
    )
    LocalModelStore(root).Create()


def SavedFirmwareDocument() -> dict[str, object]:
    """Describe a synthetic inventory export with two declared deployment destinations."""

    return {
        "schema_version": 1,
        "workspace_id": FIRMWARE_WORKSPACE_ID,
        "source_id": FIRMWARE_SOURCE_ID,
        "source_version": FIRMWARE_SOURCE_VERSION,
        "scope_reference": FIRMWARE_SCOPE_REFERENCE,
        "observed_at": FIRMWARE_OBSERVED_AT,
        "build_artifact": {"key": "example-build", "declared_sha256": FIRMWARE_BUILD_DIGEST},
        "firmware": {
            "key": "example-image", "declared_sha256": FIRMWARE_DECLARED_DIGEST, "version": "1.2",
        },
        "deployments": [{"compute_unit_key": "controller"}, {"compute_unit_key": "gateway"}],
    }


def EncodeFirmwareDocument(document: dict[str, object]) -> bytes:
    """Add original formatting so retention must preserve bytes instead of reserializing facts."""

    return (json.dumps(document, indent=2) + "\n").encode("utf-8")


def FirmwareWorkspaceBytes(root: Path) -> dict[Path, bytes]:
    """Read exact workspace file contents independently of their owner decoders."""

    return {path.relative_to(root): path.read_bytes() for path in root.rglob("*") if path.is_file()}


def RefuseFirmwareLiveAccess(*args: object, **kwargs: object) -> NoReturn:
    """Fail if the offline SDK attempts to start a live transport or external command."""

    raise AssertionError("Offline firmware import attempted live transport or execution")


def test_OfflineImportPreservesOriginalAndCanonicalDeploymentAcrossRelocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Import saved metadata, reopen the real graph and verify portable exact replay."""

    workspace = tmp_path / "workspace"
    CreateFirmwareWorkspace(workspace)
    model = LocalModelStore(workspace)
    evidence = LocalEvidenceStore(workspace / "evidence")
    empty = model.Open()
    prior = evidence.Put(
        b'{"robot":"example-robot","compute_unit":"controller"}', "inventory", "application/json",
        EvidenceProvenance(
            FIRMWARE_WORKSPACE_ID, FIRMWARE_SCOPE_REFERENCE, "synthetic.robot-inventory", "1", None,
            FIRMWARE_OBSERVED_AT, FIRMWARE_OBSERVED_AT,
        ),
    )
    priorSource = ModelProvenance(
        prior.provenance.source_id, "run:prior-inventory", FIRMWARE_OBSERVED_AT,
        FIRMWARE_SCOPE_REFERENCE, "fixture:robot", "1", (prior.reference,),
    )
    robot = BuildRoboticsInventoryObject(
        FIRMWARE_WORKSPACE_ID, RoboticsInventoryKind.ROBOT, "example-robot", provenance=priorSource,
    )
    compute = BuildRoboticsInventoryObject(
        FIRMWARE_WORKSPACE_ID, RoboticsInventoryKind.COMPUTE_UNIT, "controller",
        provenance=priorSource,
    )
    compute = replace(compute, attributes={**compute.attributes, "label": "Existing controller"})
    contains = BuildRoboticsInventoryRelation(
        RelationKind.CONTAINS, robot, compute, provenance=priorSource,
    )
    priorBuildEvidence = evidence.Put(
        EncodeFirmwareDocument({
            "build": "example-build", "declared_sha256": FIRMWARE_BUILD_DIGEST,
            "software": "ordinary-software",
        }), "inventory", "application/json",
        EvidenceProvenance(
            FIRMWARE_WORKSPACE_ID, FIRMWARE_SCOPE_REFERENCE, "synthetic.build-inventory", "1", None,
            FIRMWARE_OBSERVED_AT, FIRMWARE_OBSERVED_AT,
        ),
    )
    priorBuildSource = ModelProvenance(
        priorBuildEvidence.provenance.source_id, "run:prior-build", FIRMWARE_OBSERVED_AT,
        FIRMWARE_SCOPE_REFERENCE, "fixture:build", "1", (priorBuildEvidence.reference,),
    )
    technology = SecurityObject(
        ObjectIdentity(FIRMWARE_WORKSPACE_ID, ObjectKind.TECHNOLOGY, "ordinary-software"),
        {"label": "Previously saved ordinary software"}, (priorBuildSource,),
    )
    build = SecurityObject(
        ObjectIdentity(FIRMWARE_WORKSPACE_ID, ObjectKind.ASSET, "build-artifact/example-build"),
        {"artifact_kind": "software-build", "declared_sha256": FIRMWARE_BUILD_DIGEST,
         "label": "Existing software build"}, (priorBuildSource,),
    )
    usesSoftware = Relation(RelationKind.USES_TECHNOLOGY, build.Reference(), technology.Reference(),
                            provenance=(priorBuildSource,))
    seeded, _ = empty.Apply(objects=(robot, compute, build, technology),
                            relations=(contains, usesSoftware))
    model.Save(seeded, expected_revision=empty.revision)
    payload = EncodeFirmwareDocument(SavedFirmwareDocument())
    source = tmp_path / "firmware-inventory.json"
    source.write_bytes(payload)

    with monkeypatch.context() as guard:
        guard.setattr(socket, "socket", RefuseFirmwareLiveAccess)
        guard.setattr(socket, "create_connection", RefuseFirmwareLiveAccess)
        guard.setattr(socket, "getaddrinfo", RefuseFirmwareLiveAccess)
        guard.setattr(subprocess, "Popen", RefuseFirmwareLiveAccess)
        guard.setattr(os, "system", RefuseFirmwareLiveAccess)
        receipt = ImportFirmwareInventory(workspace, source.read_bytes())
        afterFirst = FirmwareWorkspaceBytes(workspace)
        assert ImportFirmwareInventory(workspace, payload) == receipt, "Exact retry changed receipt"
        assert FirmwareWorkspaceBytes(workspace) == afterFirst, "Exact retry changed saved files"

        relocated = tmp_path / "relocated"
        workspace.rename(relocated)
        source.unlink()
        relocatedEvidence = LocalEvidenceStore(relocated / "evidence")
        record = relocatedEvidence.Get(receipt.evidence.evidence_id)
        original = relocatedEvidence.Read(record.reference)
        assert ImportFirmwareInventory(relocated, original) == receipt, "Relocation changed receipt"
        assert FirmwareWorkspaceBytes(relocated) == afterFirst, "Replay changed saved files"

    assert record == receipt.evidence and original == payload, "Original export was not retained"
    assert record.reference.sha256 == hashlib.sha256(payload).hexdigest() != (
        FIRMWARE_DECLARED_DIGEST
    ), "Evidence digest must describe the original export bytes"
    assert record.provenance == EvidenceProvenance(
        FIRMWARE_WORKSPACE_ID, FIRMWARE_SCOPE_REFERENCE, FIRMWARE_SOURCE_ID,
        FIRMWARE_SOURCE_VERSION, None, FIRMWARE_OBSERVED_AT, FIRMWARE_OBSERVED_AT,
    ), "Original export lost its exact source attribution"
    assert relocatedEvidence.Get(prior.evidence_id) == prior, "Import lost prior inventory evidence"

    saved = LocalModelStore(relocated).Open()
    assert saved.revision == seeded.revision + 1 == receipt.modelRevision, (
        "Import must commit the complete graph in one canonical transition"
    )
    assert technology in saved.objects and robot in saved.objects and contains in saved.relations, (
        "Import lost existing software or robotics inventory"
    )
    assert usesSoftware in saved.relations, "Import lost the upstream software relationship"
    assert all(item in saved.observations for item in seeded.observations), (
        "Import discarded prior facts"
    )
    assets = {item.identity.key: item for item in saved.Objects(ObjectKind.ASSET)}
    assert set(assets) == {
        "build-artifact/example-build", "robotics/robot/example-robot",
        "robotics/firmware/example-image",
        "robotics/compute-unit/controller", "robotics/compute-unit/gateway",
    }, "Import corrupted, duplicated or omitted canonical robotics assets"
    savedBuild = assets["build-artifact/example-build"]
    assert savedBuild.Reference() == build.Reference() == receipt.buildArtifactReference, (
        "Import created a different build identity"
    )
    assert savedBuild.attributes["label"] == "Existing software build" and (
        savedBuild.attributes["declared_sha256"] == FIRMWARE_BUILD_DIGEST
        and priorBuildSource in savedBuild.provenance
    ), "Import discarded existing build facts or attribution"
    firmware = assets["robotics/firmware/example-image"]
    assert firmware.Reference() == receipt.firmwareReference, "Receipt lost the firmware identity"
    assert firmware.attributes["declared_sha256"] == FIRMWARE_DECLARED_DIGEST and (
        firmware.attributes["version"] == "1.2"
        and firmware.attributes["build_artifact_reference"] == savedBuild.Reference()
    ), "Firmware lost its declared digest, version or build provenance"
    buildEdge = next(item for item in saved.relations if item.kind is RelationKind.RELATED_TO)
    assert buildEdge.Reference() == receipt.buildRelationReference, "Receipt lost the build edge"
    assert (buildEdge.source_reference, buildEdge.target_reference) == (
        savedBuild.Reference(), firmware.Reference(),
    ), "The build-to-firmware edge must join the previously saved build to the new firmware"
    assert buildEdge.attributes["relationship"] == "firmware-build-source", (
        "The existing relation family must preserve the declared build provenance semantics"
    )
    controller = assets["robotics/compute-unit/controller"]
    gateway = assets["robotics/compute-unit/gateway"]
    assert controller.Reference() == compute.Reference(), "Import replaced the compute identity"
    assert controller.attributes["label"] == "Existing controller", "Import lost compute metadata"
    assert priorSource in controller.provenance, "Import replaced established compute attribution"
    computeReferences = {controller.Reference(), gateway.Reference()}
    assert set(receipt.computeUnitReferences) == computeReferences, "Receipt lost a compute unit"
    deployment = tuple(item for item in saved.relations if item.kind is RelationKind.DEPLOYED_ON)
    assert len(saved.relations) == 5 and len(deployment) == 2, "Unexpected inventory edges"
    assert {item.Reference() for item in deployment} == set(receipt.deploymentReferences), (
        "Receipt lost a declared deployment edge"
    )
    assert {(item.source_reference, item.target_reference) for item in deployment} == {
        (firmware.Reference(), reference) for reference in computeReferences
    }, "Each claimed deployment must point from the firmware to the corresponding compute unit"

    for item in (savedBuild, firmware, controller, gateway, buildEdge, *deployment):
        assert any(
            provenance.evidence_references == (record.reference,)
            and provenance.source_id == FIRMWARE_SOURCE_ID
            and provenance.scope_reference == FIRMWARE_SCOPE_REFERENCE
            and provenance.execution is None
            for provenance in item.provenance
        ), "A stored fact lost the original metadata attribution"

    sourceFacts = tuple(item for item in saved.observations
                        if item.kind == "robotics-firmware-source")
    assert any(
        item.subject_reference == firmware.Reference()
        and item.attributes["evidence_id"] == record.evidence_id
        and item.provenance.evidence_references == (record.reference,)
        for item in sourceFacts
    ), "The canonical observation cannot resolve the verified original manifest"
    assert saved.Objects(ObjectKind.FINDING) == (), "Source claims created inferred findings"
    version = ReachabilityModelVersion.FromModel(saved)
    claims = ReadReachabilityClaims(saved, (), workspace_root=relocated,
        expected_model_version=version, context_reference="fixture:firmware-import",
        scope_reference=FIRMWARE_SCOPE_REFERENCE, at=FIRMWARE_OBSERVED_AT)
    projection = ProjectReachability(saved, (buildEdge.Reference(),), claims,
                                     expected_model_version=version)
    assert not claims.claims and projection.transitions[0].state is ReachabilityState.UNKNOWN, (
        "Declared build provenance acquired an assessed reachability state"
    )


@pytest.mark.parametrize("invalid", ["malformed-json", "second-deployment", "foreign-workspace"])
def test_InvalidFirmwareImportLeavesWorkspaceIntact(tmp_path: Path, invalid: str) -> None:
    """Reject unreadable or inapplicable exports without publishing partial deployment facts."""

    workspace = tmp_path / "workspace"
    CreateFirmwareWorkspace(workspace)
    valid = EncodeFirmwareDocument(SavedFirmwareDocument())
    ImportFirmwareInventory(workspace, valid)
    before = FirmwareWorkspaceBytes(workspace)
    document = SavedFirmwareDocument()

    if invalid == "malformed-json":
        payload = valid[:-3]

    elif invalid == "second-deployment":
        document["deployments"] = [{"compute_unit_key": "another"}, {"compute_unit_key": ""}]
        payload = EncodeFirmwareDocument(document)

    else:
        document["workspace_id"] = "foreign-workspace"
        payload = EncodeFirmwareDocument(document)

    with pytest.raises(ValueError):
        ImportFirmwareInventory(workspace, payload)

    assert FirmwareWorkspaceBytes(workspace) == before, "Refused metadata changed saved files"


def test_ReplayRefusesCorruptedOriginalWithoutChangingCanonicalModel(tmp_path: Path) -> None:
    """A matching client payload cannot repair or conceal corrupt retained evidence."""

    workspace = tmp_path / "workspace"
    CreateFirmwareWorkspace(workspace)
    payload = EncodeFirmwareDocument(SavedFirmwareDocument())
    receipt = ImportFirmwareInventory(workspace, payload)
    rawFile = workspace / "evidence" / receipt.evidence.reference.locator
    rawFile.write_bytes(b"!" + payload[1:])
    before = FirmwareWorkspaceBytes(workspace)

    with pytest.raises(EvidenceIntegrityError):
        ImportFirmwareInventory(workspace, payload)

    assert FirmwareWorkspaceBytes(workspace) == before, "Corruption refusal changed saved files"


def test_ProfileV1AcceptsExactlyTheDeclaredDirectionMatrix():
    """Use the fixture as an independent role-pair oracle for the profile constructor."""

    roles = ROBOTICS_PROFILE["assets"]
    allowed = {(kind, roles[source], roles[target])
               for kind, source, target in ROBOTICS_PROFILE["relations"]}
    assert ROBOTICS_PROFILE["profile_version"] == 1, "Expected the v1 fixture contract"
    assert set(roles.values()) == {role.value for role in RoboticsInventoryKind}, (
        "Expected exact v1 inventory roles"
    )
    sources = {role: BuildRoboticsInventoryObject(
        "synthetic", role, "source", provenance=ROBOTICS_PROFILE_PROVENANCE,
    ) for role in RoboticsInventoryKind}
    targets = {role: BuildRoboticsInventoryObject(
        "synthetic", role, "target", provenance=ROBOTICS_PROFILE_PROVENANCE,
    ) for role in RoboticsInventoryKind}

    for kind, sourceRole, targetRole in product(RelationKind, sources, targets):
        source = sources[sourceRole]
        target = targets[targetRole]

        if (kind.value, sourceRole.value, targetRole.value) in allowed:
            edge = BuildRoboticsInventoryRelation(
                kind, source, target, provenance=ROBOTICS_PROFILE_PROVENANCE,
            )
            assert (edge.kind, edge.source_reference, edge.target_reference) == (
                kind, source.Reference(), target.Reference(),
            ), "The profile changed the supplied relationship or direction"

        else:
            with pytest.raises(ValueError, match="profile v1 RelationKind|roles and direction"):
                BuildRoboticsInventoryRelation(
                    kind, source, target, provenance=ROBOTICS_PROFILE_PROVENANCE,
                )


@pytest.mark.parametrize(
    "kind", sorted({row[0] for row in ROBOTICS_PROFILE["relations"]} - {"contains"}),
)
def test_AttributedWireKindsRejectMissingEvidenceOnReload(kind):
    """Canonical model decoding enforces attribution even outside the profile constructor."""

    _, sourceKey, targetKey = next(row for row in ROBOTICS_PROFILE["relations"] if row[0] == kind)
    source, target = (
        BuildRoboticsInventoryObject(
            "synthetic", RoboticsInventoryKind(ROBOTICS_PROFILE["assets"][key]), key,
            provenance=ROBOTICS_PROFILE_PROVENANCE,
        ) for key in (sourceKey, targetKey)
    )
    edge = BuildRoboticsInventoryRelation(
        RelationKind(kind), source, target, provenance=ROBOTICS_PROFILE_PROVENANCE,
    )
    state, _ = ModelState("synthetic").Apply(objects=(source, target), relations=(edge,))
    document = state.ToDict()
    document["relations"][0]["provenance"][0]["evidence_references"] = []

    with pytest.raises(ValueError, match=f"{kind} relation requires evidence references"):
        ModelState.FromDict(document)


def test_SavedProfileDeclarationsCoexistAndProjectThroughEveryLens(tmp_path):
    """Every declaration remains attributable and selectable on one reopened mixed revision."""

    workspaceId = "synthetic"
    workspaceRoot = tmp_path / "workspace"
    LocalWorkspaceStore(workspaceRoot).Create(
        WorkspaceConfiguration("Mixed inventory"), workspaceId,
    )
    model = LocalModelStore(workspaceRoot)
    initial = model.Create()
    evidence = LocalEvidenceStore(workspaceRoot / "evidence")
    time = "2026-01-01T00:00:00Z"
    source = EvidenceProvenance(workspaceId, "scope:fixture", "profile-fixture", "1", None,
                                time, time)
    raw = ROBOTICS_PROFILE_FIXTURE.read_bytes()
    retained = evidence.Put(raw, "inventory", "application/json", source)
    provenance = ModelProvenance(
        source.source_id, retained.evidence_id, time, source.scope_reference, "fixture:profile",
        source.source_version, (retained.reference,),
    )
    declared = replace(provenance, target_reference="fixture:relationships")
    assets = {key: BuildRoboticsInventoryObject(
        workspaceId, RoboticsInventoryKind(role), key, provenance=provenance,
    ) for key, role in ROBOTICS_PROFILE["assets"].items()}
    relationships = tuple(BuildRoboticsInventoryRelation(
        RelationKind(kind), assets[fromKey], assets[toKey], provenance=declared,
    ) for kind, fromKey, toKey in ROBOTICS_PROFILE["relations"])
    host = SecurityObject(ObjectIdentity(workspaceId, ObjectKind.HOST, "192.0.2.10"), {},
                          (provenance,))
    software = SecurityObject(ObjectIdentity(workspaceId, ObjectKind.TECHNOLOGY, "sample-software"),
                              {}, (provenance,))
    ordinary = Relation(RelationKind.USES_TECHNOLOGY, host.Reference(), software.Reference(),
                        provenance=(declared,))
    objects = (host, software, *assets.values())
    relations = (ordinary, *relationships)
    proposed, _ = initial.Apply(objects=objects, relations=relations)
    model.Save(proposed, expected_revision=initial.revision)
    reopened = model.Open()

    assert reopened == proposed, "Save and Open changed the canonical mixed snapshot"
    assert tuple(sorted(item.Reference() for item in objects)) == tuple(
        item.Reference() for item in reopened.objects
    ), "An ordinary or robotics object was lost"
    assert tuple(sorted(edge.Reference() for edge in relations)) == tuple(
        edge.Reference() for edge in reopened.relations
    ), "Independent declarations on the same pair were collapsed"
    assert all(edge.provenance == (declared,) for edge in reopened.relations), (
        "Relation attribution was lost"
    )
    assert evidence.Read(retained.reference) == raw, "Evidence did not verify against fixture bytes"
    assert all(item.provenance == (provenance,) for item in reopened.objects), (
        "Object attribution was lost"
    )
    assert len(reopened.observations) == len(objects) + len(relations), (
        "Apply did not preserve each attributed inventory record"
    )
    assert reopened.Apply(objects=objects, relations=relations)[0] == reopened, (
        "Exact attributed fixture replay changed the saved snapshot"
    )

    validator = Draft202012Validator(SCHEMA)
    query = LensQuery(object_kinds=(ObjectKind.ASSET,), attributes_match={
        "domain_profile": "robotics",
    }, require_provenance=True)
    selectedKind = RelationKind.DECLARED_REACHABILITY
    selected = replace(query, relation_kinds=(selectedKind,))
    profileObjects = {item.Reference() for item in assets.values()}
    profileRelations = {edge.Reference() for edge in relationships}

    for lens in LENS_CATALOG:
        mixed = lens.Project(reopened, LensQuery(require_provenance=True))
        profile = lens.Project(reopened, query)
        narrowed = lens.Project(reopened, selected)

        for view in (mixed, profile, narrowed):
            validator.validate(view)

        assert set(mixed["object_references"]) == {item.Reference() for item in objects}, (
            f"{lens.identifier} lost an ordinary or robotics object"
        )
        assert set(mixed["relation_references"]) == {edge.Reference() for edge in relations}, (
            f"{lens.identifier} lost an ordinary or robotics relation"
        )
        assert set(profile["object_references"]) == profileObjects, (
            f"{lens.identifier} failed to select exactly the profile assets"
        )
        assert set(profile["relation_references"]) == profileRelations, (
            f"{lens.identifier} failed to select exactly the profile relations"
        )
        assert set(narrowed["relation_references"]) == {
            edge.Reference() for edge in relationships if edge.kind is selectedKind
        }, f"{lens.identifier} failed to select the declared inventory wire kind"

    assert model.Open() == reopened, "Projecting a lens changed the saved snapshot"
