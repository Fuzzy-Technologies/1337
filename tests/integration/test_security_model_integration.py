# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Real SDK, evidence, workspace, and model persistence integration using local synthetic data."""

from __future__ import annotations

import json
import os
import runpy
import shutil
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Barrier
from typing import NoReturn

import pytest

from fuzzy1337.adapters import (
    AdapterExecution,
    AdapterInvocation,
    AdapterReport,
    AdapterRequest,
    AdapterResult,
    ExecutionState,
    ImpactLevel,
    NormalizedFinding,
    NormalizedObservation,
    ObjectEnrichment,
    RelationEnrichment,
)
from fuzzy1337.evidence import EvidenceProvenance, LocalEvidenceStore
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
from fuzzy1337.workspace import (
    LocalWorkspaceStore,
    WorkspaceBusyError,
    WorkspaceConfiguration,
    WorkspaceConflictError,
)
from tests.contract.test_attack_path_scenario import IndexById, LoadJson

ROBOTICS_EXAMPLE = Path(__file__).resolve().parents[2] / "docs/examples/robotics_inventory.py"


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
) -> None:
    """Use the documented script entry point with live transport and process tripwires."""

    def Refuse(*args: object, **kwargs: object) -> NoReturn:
        """Fail if the synthetic example attempts live communication or command execution."""

        raise AssertionError("Synthetic inventory example attempted live execution or transport")

    with monkeypatch.context() as guard:
        guard.setattr(sys, "argv", [str(ROBOTICS_EXAMPLE), str(workspace)])
        guard.setattr(socket, "socket", Refuse)
        guard.setattr(socket, "create_connection", Refuse)
        guard.setattr(socket, "getaddrinfo", Refuse)
        guard.setattr(subprocess, "Popen", Refuse)
        guard.setattr(os, "system", Refuse)

        with pytest.raises(SystemExit) as result:
            runpy.run_path(str(ROBOTICS_EXAMPLE), run_name="__main__")

    assert result.value.code == expectedExit, "The example entry point returned the wrong status"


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
