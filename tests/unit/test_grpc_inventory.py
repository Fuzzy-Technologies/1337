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
from fuzzy1337.grpc_inventory import ViewRetainedGrpcInventory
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
    """Publish and register selected test bytes through all existing local owners."""

    workspaceStore = LocalWorkspaceStore(root)
    workspace = workspaceStore.Create(WorkspaceConfiguration("Catalog review"), "catalog-owned")
    scope = LocalScopeStore(root).Create(ScopeSnapshot("owned", workspace.workspace_id))
    fields = {
        "workspace_id": workspace.workspace_id, "scope_reference": scope.Reference(),
        "source_id": "inventory.grpc-descriptor", "source_version": "descriptor-v3",
        "tool_version": "compiler-31", "started_at": STAMP, "finished_at": STAMP,
    }
    record = LocalEvidenceStore(root / "evidence").Put(
        raw, role, mediaType, EvidenceProvenance(**(fields | provenance)),
    )
    workspaceStore.Save(replace(
        workspace, scope_references=(scope.Reference(),),
        evidence_record_references=(record.evidence_id,) if registerManifest else (),
        evidence_references=(record.reference,) if registerReference else (),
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
    b"[]", b'{"file":[]}', b'{"file":null}', b'{"file":[{}],"other":false}',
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
