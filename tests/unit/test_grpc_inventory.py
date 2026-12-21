# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Retained gRPC declaration review through the actual workspace and offline API route."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import sys
from dataclasses import replace

import pytest

from fuzzy1337.api_commands import RunApiCommands
from fuzzy1337.cli import Main
from fuzzy1337.evidence import EvidenceIntegrityError, EvidenceProvenance, LocalEvidenceStore
from fuzzy1337.grpc_inventory import (
    CompareGrpcMethodDeclarations,
    CompareRetainedGrpcInventory,
    ViewRetainedGrpcInventory,
)
from fuzzy1337.scope import LocalScopeStore, ScopeSnapshot
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceConfiguration
from tests.api_import_helpers import Files

STAMP = "2026-12-03T08:00:00+00:00"
PRIVATE_MARKER = "discarded-descriptor-placeholder"


def Method(name, **streaming):
    """Provide one benign method declaration with caller-selected streaming flags."""

    return {
        "name": name, "inputType": ".catalog.Query", "outputType": ".catalog.Result",
        **streaming,
    }


def Descriptor():
    """Provide several legitimate nominal declarations alongside ignored source details."""

    return {"file": [
        {
            "name": PRIVATE_MARKER + ".proto",
            "package": "catalog",
            "messageType": [{"name": "Query", "field": [{"name": PRIVATE_MARKER}]}],
            "sourceCodeInfo": {"location": [{"leadingComments": PRIVATE_MARKER}]},
            "service": [{"name": "Products", "method": [
                Method("Watch", serverStreaming=True),
                Method("Lookup"),
                Method("Dialogue", clientStreaming=True, serverStreaming=True),
                Method("Upload", clientStreaming=True, serverStreaming=False),
            ]}],
        },
        {"name": "plain.proto", "service": [{"name": "Archive"}]},
    ]}


def Retain(root, raw, *, role="grpc-descriptor-set", mediaType="application/json",
           registerManifest=True, registerReference=True, **provenance):
    """Create the workspace and acknowledge its first selected original."""

    LocalWorkspaceStore(root).Create(WorkspaceConfiguration("Catalog review"), "catalog-owned")

    return AddRetained(
        root, raw, role=role, mediaType=mediaType, registerManifest=registerManifest,
        registerReference=registerReference, **provenance,
    )


def AddRetained(root, raw, *, role="grpc-descriptor-set", mediaType="application/json",
                scopeId="owned", registerManifest=True, registerReference=True, **provenance):
    """Publish and register selected bytes without altering prior acknowledgements."""

    workspaceStore = LocalWorkspaceStore(root)
    workspace = workspaceStore.Open()
    scopeReference = "scope:" + scopeId
    scopeReferences = workspace.scope_references

    if scopeReference not in scopeReferences:
        LocalScopeStore(root).Create(ScopeSnapshot(scopeId, workspace.workspace_id))
        scopeReferences += (scopeReference,)

    fields = {
        "workspace_id": workspace.workspace_id, "scope_reference": scopeReference,
        "source_id": "inventory.grpc-descriptor", "source_version": "descriptor-v3",
        "tool_version": "compiler-31", "started_at": STAMP, "finished_at": STAMP,
    }
    record = LocalEvidenceStore(root / "evidence").Put(
        raw, role, mediaType, EvidenceProvenance(**(fields | provenance)),
    )
    manifestReferences = workspace.evidence_record_references
    rawReferences = workspace.evidence_references

    if registerManifest and record.evidence_id not in manifestReferences:
        manifestReferences += (record.evidence_id,)

    if registerReference and record.reference not in rawReferences:
        rawReferences += (record.reference,)

    workspaceStore.Save(replace(
        workspace, scope_references=scopeReferences,
        evidence_record_references=manifestReferences, evidence_references=rawReferences,
    ))

    return record


def test_ReviewProjectsStableIdentitiesAndExactSourcePointers(tmp_path, monkeypatch):
    """Generate only declared service/method metadata and verify the original-byte binding."""

    root = tmp_path / "original"
    raw = json.dumps(Descriptor()).encode()
    record = Retain(root, raw)
    before = Files(root)

    def RefuseSocket(*args, **kwargs):
        """Tripwire any attempt to turn declarations into transport."""

        pytest.fail("The descriptor review attempted a network operation")

    monkeypatch.setattr(socket, "getaddrinfo", RefuseSocket)
    monkeypatch.setattr(socket, "socket", RefuseSocket)
    value = ViewRetainedGrpcInventory(root, record.evidence_id)
    services = value["services"]
    assert [item["identity"] for item in services] == [
        "grpc:service:Archive", "grpc:service:catalog.Products",
    ], "Service identities must be qualified and stable independently of original order"
    assert value["service_count"] == 2 and value["method_count"] == 4, (
        "The inventory must count declarations only"
    )
    methods = services[1]["methods"]
    assert [(item["name"], item["streaming_mode"], item["source_pointer"]) for item in methods] == [
        ("Dialogue", "bidirectional-streaming", "/file/0/service/0/method/2"),
        ("Lookup", "unary", "/file/0/service/0/method/1"),
        ("Upload", "client-streaming", "/file/0/service/0/method/3"),
        ("Watch", "server-streaming", "/file/0/service/0/method/0"),
    ], "Every streaming pairing and pointer must match its original declaration"
    assert methods[3] == {
        "kind": "grpc-method", "identity": "grpc:method:catalog.Products.Watch", "name": "Watch",
        "input_type": ".catalog.Query", "output_type": ".catalog.Result",
        "streaming_mode": "server-streaming", "source_pointer": "/file/0/service/0/method/0",
    }, "The method record must stay declaration-only and retain its exact coordinate"
    assert value["source"] == {
        "evidence_id": record.evidence_id, "sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw), "scope_reference": "scope:owned",
        "source_id": "inventory.grpc-descriptor", "source_version": "descriptor-v3",
        "tool_version": "compiler-31", "started_at": record.provenance.started_at,
        "finished_at": record.provenance.finished_at,
    }, "The verified result must preserve the exact acquisition provenance"
    assert PRIVATE_MARKER not in json.dumps(value), "Non-declaration content escaped the view"
    assert Files(root) == before, "Review must preserve all existing saved bytes"


def test_ReviewUsesOriginalPointersAfterWorkspaceRelocation(tmp_path, capsys):
    """Verify schema-one command output and byte-preserving review on a moved workspace."""

    original = tmp_path / "original"
    record = Retain(original, json.dumps(Descriptor()).encode())
    arguments = ["api", "review-grpc", str(original), "--evidence", record.evidence_id]
    assert Main([*arguments, "--json"]) == 0, "Review route failed"
    before = capsys.readouterr().out
    saved = Files(original)
    moved = original.rename(tmp_path / "moved")
    arguments[2] = str(moved)
    assert Main([*arguments, "--json"]) == 0, "Relocated review failed"
    after = capsys.readouterr().out
    assert after == before and Files(moved) == saved, (
        "Relocation must preserve both view identity and owner bytes"
    )
    assert Main(arguments) == 0, "Human summary failed"
    assert capsys.readouterr().out == "api.review-grpc: succeeded\nservices: 2\nmethods: 4\n", (
        "Human summary must identify the exact review and counts"
    )


def ComparisonArguments(root, baseline, comparison):
    """Create the exact selected-pair product invocation."""

    return [
        "api", "review-grpc", str(root), "--evidence", baseline.evidence_id,
        "--compare-evidence", comparison.evidence_id,
    ]


@pytest.mark.parametrize("raw", [b"{}", b'{"file":[]}'])
def test_ReviewAndCompareExplicitEmptyDescriptorSet(tmp_path, capsys, raw):
    """Keep acknowledged empty snapshots attributable when the final file is removed or added."""

    root = tmp_path / "source"
    original = Retain(root, json.dumps(Descriptor()).encode())
    empty = AddRetained(root, raw, scopeId="empty")
    saved = Files(root)
    review = ["api", "review-grpc", str(root), "--evidence", empty.evidence_id, "--json"]
    assert Main(review) == 0, "A registered empty ProtoJSON descriptor must be reviewable"
    inventory = json.loads(capsys.readouterr().out)["inventory"]
    assert (inventory["services"], inventory["method_count"], inventory["service_count"]) == (
        [], 0, 0,
    ), "An empty descriptor set must contain zero declarations"
    assert inventory["source"]["evidence_id"] == empty.evidence_id and (
        inventory["source"]["sha256"] == hashlib.sha256(raw).hexdigest()
    ), "The exact empty encoding must remain attributable"

    for baseline, candidate, change in (
        (original, empty, "removed"), (empty, original, "added"),
    ):
        args = ComparisonArguments(root, baseline, candidate)
        assert Main([*args, "--json"]) == 0, "A declared empty capture must support comparison"
        result = json.loads(capsys.readouterr().out)["inventory"]
        serviceChanges = result["service_changes"]
        opposite = "added" if change == "removed" else "removed"
        assert (
            result[f"{change}_count"], result[f"{opposite}_count"], result["changed_count"],
        ) == (4, 0, 0), "All methods must be attributed to the populated selection"
        assert (serviceChanges[f"{change}_count"], serviceChanges[f"{opposite}_count"]) == (
            2, 0,
        ), "All services must be attributed to the populated selection"
        assert [row["source_pointer"] for row in serviceChanges[change]] == [
            "/file/1/service/0", "/file/0/service/0",
        ] and {row["source_pointer"] for row in result[change]} == {
            f"/file/0/service/0/method/{index}" for index in range(4)
        }, "The populated selection must keep all exact declaration pointers"
        assert result["baseline_source"]["evidence_id"] == baseline.evidence_id and (
            result["comparison_source"]["evidence_id"] == candidate.evidence_id
        ), "Reversing the comparison must reverse both exact sources"

    assert Files(root) == saved, "Reviewing an empty selection must preserve all original files"


def test_CompareReportsOrderedMethodChangesWithBothOriginals(tmp_path, capsys, monkeypatch):
    """Compare only projected fields, retaining independent source pointers and scopes."""

    root = tmp_path / "original"
    oldRaw = json.dumps(Descriptor()).encode()
    baseline = Retain(root, oldRaw)
    newRaw = json.dumps({"file": [
        {"service": [{"name": "Archive"}]},
        {"package": "catalog", "service": [{"name": "Products", "method": [
            Method("Lookup"),
            Method("Read"),
            Method("List"),
            Method("Watch", clientStreaming=True) | {
                "inputType": ".catalog.Filter", "outputType": ".catalog.Updates",
                "options": {"note": PRIVATE_MARKER},
            },
        ]}]},
    ]}).encode()
    comparison = AddRetained(root, newRaw, scopeId="comparison", source_version="descriptor-v4")
    saved = Files(root)

    def RefuseSocket(*args, **kwargs):
        """Tripwire any attempt to open a live protocol client."""

        pytest.fail("The descriptor comparison attempted a network operation")

    monkeypatch.setattr(socket, "getaddrinfo", RefuseSocket)
    monkeypatch.setattr(socket, "socket", RefuseSocket)
    arguments = ComparisonArguments(root, baseline, comparison)
    assert Main([*arguments, "--json"]) == 0, "The retained pair failed offline comparison"
    stdout = capsys.readouterr().out
    view = json.loads(stdout)["inventory"]
    assert view["kind"] == "grpc-method-comparison" and (
        view["added_count"], view["removed_count"], view["changed_count"]
    ) == (2, 2, 1), "Projected declaration counts were not derived from the exact selected pair"
    assert [(entry["identity"], entry["source_pointer"]) for entry in view["added"]] == [
        ("grpc:method:catalog.Products.List", "/file/1/service/0/method/2"),
        ("grpc:method:catalog.Products.Read", "/file/1/service/0/method/1"),
    ], "Additions must use stable identity order and candidate source coordinates"
    assert [(entry["identity"], entry["source_pointer"]) for entry in view["removed"]] == [
        ("grpc:method:catalog.Products.Dialogue", "/file/0/service/0/method/2"),
        ("grpc:method:catalog.Products.Upload", "/file/0/service/0/method/3"),
    ], "Removals must preserve baseline declaration coordinates"
    change, = view["changed"]
    assert change["identity"] == "grpc:method:catalog.Products.Watch", (
        "A moved but unchanged declaration must not count as a change"
    )
    fields = ("input_type", "output_type", "streaming_mode", "source_pointer")
    assert change["changed_fields"] == list(fields[:3]), "The comparison field list drifted"
    assert tuple(change["baseline"][field] for field in fields) == (
        ".catalog.Query", ".catalog.Result", "server-streaming", "/file/0/service/0/method/0",
    ), "The old declaration and its original pointer must remain attributable"
    assert tuple(change["comparison"][field] for field in fields) == (
        ".catalog.Filter", ".catalog.Updates", "client-streaming", "/file/1/service/0/method/3",
    ), "The compared declaration and its original pointer must remain attributable"
    for field, raw, record in (
        ("baseline_source", oldRaw, baseline), ("comparison_source", newRaw, comparison),
    ):
        source = view[field]
        assert source["evidence_id"] == record.evidence_id and source["sha256"] == (
            hashlib.sha256(raw).hexdigest()
        ) and source["scope_reference"] == record.provenance.scope_reference, (
            "Each side must carry its own exact manifest, original bytes and scope"
        )

    assert PRIVATE_MARKER not in stdout and Files(root) == saved, (
        "A comparison must omit unused source details and preserve workspace bytes"
    )
    assert Main([*arguments, "--json"]) == 0 and capsys.readouterr().out == stdout, (
        "Repeated selection of the same pair must be deterministic"
    )
    assert Main(arguments) == 0 and capsys.readouterr().out == (
        "api.review-grpc: succeeded\nadded: 2\nremoved: 2\nchanged: 1\n"
    ), "The explicit comparison must have its own human summary"


def test_CompareKeepsEmptyServiceChangesAttributed(tmp_path, capsys):
    """Keep added and removed service declarations even when no methods differ."""

    root = tmp_path / "source"
    baseline = Retain(root, json.dumps({"file": [
        {"package": "alpha", "service": [{"name": "Moved", "method": [Method("Read")]}]},
        {"package": "zeta", "service": [
            {"name": "Stopped", "options": {"note": PRIVATE_MARKER}}, {"name": "Archived"},
        ]},
    ]}).encode())
    comparison = AddRetained(root, json.dumps({"file": [
        {"package": "alpha", "service": [
            {"name": "Zeta"}, {"name": "Moved", "method": [Method("Read")]}, {"name": "Beta"},
        ]},
    ]}).encode(), scopeId="comparison")
    saved = Files(root)
    arguments = ComparisonArguments(root, baseline, comparison)
    assert Main([*arguments, "--json"]) == 0, "Both registered descriptors must compare"
    output = capsys.readouterr().out
    result = json.loads(output)["inventory"]
    assert result["added_count"] == result["removed_count"] == result["changed_count"] == 0, (
        "Method comparison counts must remain stable when only service membership changes"
    )
    assert result["service_changes"] == {
        "added_count": 2, "removed_count": 2,
        "added": [
            {"kind": "grpc-service", "identity": "grpc:service:alpha.Beta",
             "name": "alpha.Beta", "source_pointer": "/file/0/service/2"},
            {"kind": "grpc-service", "identity": "grpc:service:alpha.Zeta",
             "name": "alpha.Zeta", "source_pointer": "/file/0/service/0"},
        ],
        "removed": [
            {"kind": "grpc-service", "identity": "grpc:service:zeta.Archived",
             "name": "zeta.Archived", "source_pointer": "/file/1/service/1"},
            {"kind": "grpc-service", "identity": "grpc:service:zeta.Stopped",
             "name": "zeta.Stopped", "source_pointer": "/file/1/service/0"},
        ],
    }, "Service-only changes must retain ordered, original coordinates without nested methods"
    for label, record in (("baseline_source", baseline), ("comparison_source", comparison)):
        assert (
            result[label]["evidence_id"], result[label]["sha256"], result[label]["scope_reference"]
        ) == (record.evidence_id, record.reference.sha256, record.provenance.scope_reference), (
            "The original source of a service pointer must stay individually attributable"
        )

    assert PRIVATE_MARKER not in output and Files(root) == saved, (
        "The comparison must omit options and preserve every workspace byte"
    )
    moved = root.rename(tmp_path / "relocated")
    arguments[2] = str(moved)
    assert Main([*arguments, "--json"]) == 0 and capsys.readouterr().out == output, (
        "Relocation must preserve both source attributions and the exact result"
    )
    assert Files(moved) == saved, "Reviewing the moved workspace must make no writes"


@pytest.mark.parametrize("sameManifest", [False, True])
def test_CompareIgnoresUnexaminedBodiesAndReadsTheSameManifestOnce(
    tmp_path, capsys, monkeypatch, sameManifest,
):
    """Report only declaration differences, including zero-change pair selections."""

    root = tmp_path / "original"
    descriptor = Descriptor()
    baseline = Retain(root, json.dumps(descriptor).encode())
    descriptor["file"][0]["messageType"] = [{"name": "Query", "field": [{"name": "other"}]}]
    comparison = baseline if sameManifest else AddRetained(root, json.dumps(descriptor).encode())
    saved = Files(root)
    originalRead = LocalEvidenceStore.Read
    reads = []

    def RecordRead(store, reference):
        """Count verification reads without replacing the evidence owner."""

        reads.append(reference)

        return originalRead(store, reference)

    monkeypatch.setattr(LocalEvidenceStore, "Read", RecordRead)
    assert Main([*ComparisonArguments(root, baseline, comparison), "--json"]) == 0, (
        "An identical selection or a body-only change must be a successful comparison"
    )
    view = json.loads(capsys.readouterr().out)["inventory"]
    assert (view["added"], view["removed"], view["changed"]) == ([], [], []), (
        "Body changes must not be reported as declaration differences"
    )
    assert view["service_changes"] == {
        "added_count": 0, "removed_count": 0, "added": [], "removed": [],
    }, "An identical service selection or a body-only change must leave membership unchanged"
    expectedReads = [baseline.reference]

    if not sameManifest:
        expectedReads.append(comparison.reference)

    assert reads == expectedReads, "The original bytes must be verified once per selected manifest"
    assert Files(root) == saved, "A successful empty comparison must preserve the workspace"


@pytest.mark.parametrize("override", [
    {"registerManifest": False}, {"registerReference": False}, {"role": "descriptor-decoy"},
])
def test_ComparePreflightsBothReceiptsBeforeReadingOriginals(
    tmp_path, capsys, monkeypatch, override,
):
    """An invalid second selection must leave both originals unread."""

    root = tmp_path / "owned"
    baseline = Retain(root, json.dumps(Descriptor()).encode())
    comparison = AddRetained(root, b'{"file":[{}]}', **override)
    saved = Files(root)

    def RefuseRead(*args, **kwargs):
        """Tripwire raw blob access before both selections pass admission."""

        pytest.fail("An inadmissible pair attempted to read original bytes")

    monkeypatch.setattr(LocalEvidenceStore, "Read", RefuseRead)
    assert Main([*ComparisonArguments(root, baseline, comparison), "--json"]) == 4, (
        "The comparison accepted an unacknowledged or incompatible second original"
    )
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["failure"] == "integrity" and outcome["inventory"] is None, (
        "Pair admission must not expose any partial inventory"
    )
    assert Files(root) == saved, "Admission refusal must leave the store intact"


@pytest.mark.parametrize("owner", ["workspace", "baseline-scope", "comparison-scope"])
def test_CompareRechecksBothSourceScopesAndCommonWorkspaceAfterReads(
    tmp_path, capsys, monkeypatch, owner,
):
    """A later change must fail even when the earlier descriptor read succeeded."""

    root = tmp_path / "owned"
    baseline = Retain(root, json.dumps(Descriptor()).encode())
    comparison = AddRetained(root, b'{"file":[{}]}', scopeId="candidate")
    originalRead = LocalEvidenceStore.Read

    def ChangeOwner(store, reference):
        """Advance one real owner while the other original is read."""

        raw = originalRead(store, reference)

        if reference == comparison.reference:
            if owner == "workspace":
                workspaceStore = LocalWorkspaceStore(root)
                workspaceStore.Save(workspaceStore.Open())

            else:
                scopeStore = LocalScopeStore(root)
                selected = "owned" if owner == "baseline-scope" else "candidate"
                scopeStore.Save(scopeStore.Open(selected))

        return raw

    monkeypatch.setattr(LocalEvidenceStore, "Read", ChangeOwner)
    assert Main([*ComparisonArguments(root, baseline, comparison), "--json"]) == 4, (
        "The comparison published a result after a selected owner changed"
    )
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["failure"] == "integrity" and outcome["inventory"] is None, (
        "A changed owner must invalidate the entire comparison"
    )


def test_CompareRechecksOwnersAfterAssemblingDifferences(tmp_path, capsys, monkeypatch):
    """Reject a completed comparison if its workspace basis advanced while computing it."""

    root = tmp_path / "owned"
    baseline = Retain(root, json.dumps(Descriptor()).encode())
    comparison = AddRetained(root, b'{"file":[{}]}', scopeId="candidate")

    def ChangeWorkspace(inventories):
        """Advance the real workspace after the pure comparison has been composed."""

        result = CompareGrpcMethodDeclarations(inventories)
        workspaceStore = LocalWorkspaceStore(root)
        workspaceStore.Save(workspaceStore.Open())

        return result

    monkeypatch.setattr("fuzzy1337.grpc_inventory.CompareGrpcMethodDeclarations", ChangeWorkspace)
    assert Main([*ComparisonArguments(root, baseline, comparison), "--json"]) == 4, (
        "The comparison published differences after the workspace advanced"
    )
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["failure"] == "integrity" and outcome["inventory"] is None, (
        "The terminal owner check must reject a stale projection without partial output"
    )


@pytest.mark.parametrize("selected", ["baseline", "comparison"])
def test_CompareRefusesDisappearingManifestDuringOriginalRead(
    tmp_path, capsys, monkeypatch, selected,
):
    """Recheck both selected acquisition manifests before publishing the comparison."""

    root = tmp_path / "owned"
    baseline = Retain(root, json.dumps(Descriptor()).encode())
    comparison = AddRetained(root, b'{"file":[{}]}')
    record = baseline if selected == "baseline" else comparison
    digest = record.evidence_id.removeprefix("sha256:")
    manifest = root / "evidence" / "records" / f"{digest}.json"
    originalRead = LocalEvidenceStore.Read

    def RemoveManifest(store, reference):
        """Remove a selected receipt after the comparison bytes are verified."""

        raw = originalRead(store, reference)

        if reference == comparison.reference:
            manifest.unlink()

        return raw

    monkeypatch.setattr(LocalEvidenceStore, "Read", RemoveManifest)
    assert Main([*ComparisonArguments(root, baseline, comparison), "--json"]) == 4, (
        "A comparison cannot outlive either selected acquisition manifest"
    )
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["inventory"] is None and outcome["failure"] == "integrity", (
        "A missing receipt must produce a fixed refusal without a partial comparison"
    )


@pytest.mark.parametrize("override", [
    {"registerManifest": False}, {"registerReference": False}, {"role": "descriptor-decoy"},
    {"mediaType": "text/plain"}, {"workspace_id": "different-owner"},
    {"scope_reference": "scope:different"}, {"source_id": "unrelated-source"},
    {"invocation_sha256": "a" * 64},
])
def test_ReviewRefusesUnacknowledgedOrForeignEvidenceBeforeRawAccess(
    tmp_path, monkeypatch, override,
):
    """Refuse an invalid custody/profile binding before reading its original content."""

    root = tmp_path / "original"
    record = Retain(root, json.dumps(Descriptor()).encode(), **override)

    def RefuseRead(*args, **kwargs):
        """Tripwire any blob read before profile and registration validation."""

        pytest.fail("Unregistered or unrelated descriptor reached the original-byte reader")

    monkeypatch.setattr(LocalEvidenceStore, "Read", RefuseRead)
    with pytest.raises(EvidenceIntegrityError):
        ViewRetainedGrpcInventory(root, record.evidence_id)


@pytest.mark.parametrize("raw", [
    b"[]", b'{"other":false}', b'{"file":null}', b'{"file":[{}],"other":false}',
    b'{"file":[{"service":[{"name":"Private","name":"Repeated"}]}]}',
    b'{"file":[{"package":"https://placeholder.invalid/path"}]}',
    b'{"file":[{"service":[{"name":"a.Bad"}]}]}',
    b'{"file":[{"service":[{"name":"Repeated"},{"name":"Repeated"}]}]}',
    b'{"file":[{"options":NaN}]}', b"\xff", b"[" * 1500,
    json.dumps({"file": [{}] * 65}).encode(),
    json.dumps({"file": [{"service": [{"name": f"S{i}"} for i in range(129)]}]}).encode(),
    json.dumps({"file": [{"service": [{"name": "TooMany", "method": [
        Method(f"F{i}") for i in range(513)
    ]}]}]}).encode(),
    json.dumps({"file": [{"service": [{"name": "Duplicate", "method": [
        Method("Read"), Method("Read")
    ]}]}]}).encode(),
    json.dumps({"file": [{"service": [{"name": "WrongType", "method": [
        Method("Read", clientStreaming=1)
    ]}]}]}).encode(),
    json.dumps({"file": [{"service": [{"name": "WrongField", "method": [
        Method("Read", server_streaming=True)
    ]}]}]}).encode(),
])
def test_ReviewRefusesMalformedDeclarationWithoutSourceValues(tmp_path, capsys, raw):
    """Malformed inputs produce fixed refusals and retain their original bytes untouched."""

    root = tmp_path / PRIVATE_MARKER
    record = Retain(root, raw)
    saved = Files(root)
    arguments = ["review-grpc", str(root), "--evidence", record.evidence_id]
    assert RunApiCommands(arguments, sys.stdout, json_output=True) == 4, (
        "Malformed descriptor was accepted"
    )
    output = capsys.readouterr().out
    value = json.loads(output)
    assert value["failure"] == "descriptor" and value["inventory"] is None, (
        "Malformed descriptor must not expose a partial successful inventory"
    )
    assert PRIVATE_MARKER not in output and Files(root) == saved, (
        "Refusal must avoid exposing user-defined paths and changing the original bytes"
    )


@pytest.mark.parametrize("raw", [
    b'{"note":"synthetic-private-grpc"', b'{"note":"synthetic-private-grpc"}\xff',
], ids=["malformed-json", "invalid-utf8"])
def test_GrpcReviewDiscardsDecoderException(tmp_path, raw):
    """Keep the original descriptor out of decoder causes and contexts exposed by the SDK."""

    root = tmp_path / "owned"
    original = Retain(root, raw)

    with pytest.raises(ValueError) as refusal:
        ViewRetainedGrpcInventory(root, original.evidence_id)

    assert refusal.value.args == ("gRPC descriptor set is outside the declaration profile",), (
        "A malformed descriptor must retain its fixed SDK error"
    )
    assert refusal.value.__cause__ is None and refusal.value.__context__ is None, (
        "The original decoder error must not be reachable through the raised exception"
    )


@pytest.mark.parametrize("selection", ["baseline", "comparison"])
def test_GrpcPairDiscardsMalformedSelectionDecoder(tmp_path, selection):
    """Use the same fixed refusal for either side of a retained descriptor comparison."""

    root = tmp_path / "owned"
    valid = Retain(root, json.dumps(Descriptor()).encode())
    invalid = AddRetained(root, b'{"comparison":"synthetic-private-grpc"')
    pair = (invalid, valid) if selection == "baseline" else (valid, invalid)

    with pytest.raises(ValueError) as refusal:
        CompareRetainedGrpcInventory(root, pair[0].evidence_id, pair[1].evidence_id)

    assert refusal.value.__cause__ is None and refusal.value.__context__ is None, (
        "A comparison refusal kept the decoder error from the failing descriptor"
    )


def test_ReviewRefusesOverLimitBeforeOriginalRead(tmp_path, monkeypatch):
    """Limit stored descriptor size before delegated original byte verification."""

    root = tmp_path / "original"
    record = Retain(root, b" " * (256 * 1024 + 1))

    def RefuseRead(*args, **kwargs):
        """Fail if the byte budget permits a read of oversized evidence."""

        pytest.fail("Oversized descriptor reached the original byte reader")

    monkeypatch.setattr(LocalEvidenceStore, "Read", RefuseRead)
    with pytest.raises(EvidenceIntegrityError):
        ViewRetainedGrpcInventory(root, record.evidence_id)


@pytest.mark.parametrize("mutant", ["blob", "hardlink", "scope", "manifest"])
def test_ReviewRefusesChangedPhysicalOwners(tmp_path, capsys, mutant):
    """Different bytes, unsafe links, and missing owners fail with no inventory."""

    root = tmp_path / "original"
    record = Retain(root, json.dumps(Descriptor()).encode())
    original = root / "evidence" / record.reference.locator

    if mutant == "blob":
        original.write_bytes(b"?" * record.reference.size_bytes)

    elif mutant == "hardlink":
        os.link(original, tmp_path / "same-bytes")

    elif mutant == "scope":
        (root / "state" / "scopes" / "owned.json").unlink()

    else:
        (root / "evidence" / "records" / f"{record.evidence_id[7:]}.json").unlink()

    arguments = ["review-grpc", str(root), "--evidence", record.evidence_id]
    assert RunApiCommands(arguments, sys.stdout, json_output=True) == 4, (
        "Changed physical owner was accepted"
    )
    assert json.loads(capsys.readouterr().out)["inventory"] is None, (
        "A failed custody check emitted a partial inventory"
    )


def test_ReviewRefusesDeregistrationDuringOriginalRead(tmp_path, monkeypatch):
    """Detect cooperating workspace changes deterministically without taking a write lock."""

    root = tmp_path / "original"
    record = Retain(root, json.dumps(Descriptor()).encode())
    read = LocalEvidenceStore.Read

    def Deregister(store, reference):
        """Remove the registration using the actual owner during one verified source read."""

        raw = read(store, reference)
        workspaceStore = LocalWorkspaceStore(root)
        workspace = workspaceStore.Open()
        workspaceStore.Save(replace(workspace, evidence_record_references=()))

        return raw

    monkeypatch.setattr(LocalEvidenceStore, "Read", Deregister)
    with pytest.raises(EvidenceIntegrityError, match="registration changed"):
        ViewRetainedGrpcInventory(root, record.evidence_id)


def test_ReviewRejectsGrammarAndInterruptionWithoutEcho(tmp_path, capsys, monkeypatch):
    """Return conventional fixed statuses without disclosing rejected argument values."""

    arguments = ["review-grpc", str(tmp_path), "--evidence", PRIVATE_MARKER]
    assert RunApiCommands(arguments, sys.stdout, json_output=True) == 2, (
        "An invalid evidence selection must be a configuration refusal"
    )
    assert PRIVATE_MARKER not in capsys.readouterr().out, "A rejected identifier was reproduced"
    assert RunApiCommands(arguments[:-2], sys.stdout) == 2, "Evidence selection must be explicit"
    assert "failure: configuration" in capsys.readouterr().out, (
        "Plain text refusal must identify the fixed failure category"
    )

    def Interrupt(*args):
        """Interrupt the command at its retained-inventory boundary."""

        raise KeyboardInterrupt

    monkeypatch.setattr("fuzzy1337.grpc_inventory.ViewRetainedGrpcInventory", Interrupt)
    arguments[-1] = "sha256:" + "a" * 64
    assert RunApiCommands(arguments, sys.stdout, json_output=True) == 130, (
        "An interrupted review must preserve its conventional status"
    )
    status = json.loads(capsys.readouterr().out)
    assert status["failure"] == "interrupted" and status["inventory"] is None, (
        "Interruption must never be shown as an inventory"
    )


@pytest.mark.parametrize("route", ["review-grpc", "review-websocket", "review-graphql-sdl"])
def test_CompareRejectsInvalidArguments(tmp_path, capsys, route):
    """Keep pair syntax and the allowed manifest form explicit."""

    evidenceId = "sha256:" + "a" * 64
    arguments = ["api", route, str(tmp_path), "--evidence", evidenceId,
                 "--compare-evidence", PRIVATE_MARKER, "--json"]
    assert Main(arguments) == 2, "An invalid pair selection must fail immediately"
    output = capsys.readouterr().out
    outcome = json.loads(output)
    assert outcome["failure"] == "configuration" and outcome["inventory"] is None, (
        "A syntax refusal must report the fixed category without inventory"
    )
    assert PRIVATE_MARKER not in output, "A rejected manifest ID must never be echoed"
