# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Read-only OpenAPI structure through the real owners and offline API route."""

from __future__ import annotations

import hashlib
import json
import shutil
import socket
from dataclasses import replace

import pytest

from fuzzy1337.cli import Main
from fuzzy1337.evidence import EvidenceProvenance, LocalEvidenceStore
from fuzzy1337.openapi import MAX_OPENAPI_BYTES
from fuzzy1337.scope import LocalScopeStore, ScopeSnapshot
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceConfiguration
from tests.api_import_helpers import Files

STAMP = "2026-12-03T08:00:00+00:00"
PRIVATE_MARKER = "discarded-source-placeholder"


def CreateWorkspace(root):
    """Set up two independently acknowledged local scope owners without targets."""

    store = LocalWorkspaceStore(root)
    workspace = store.Create(WorkspaceConfiguration("Owned originals"), "openapi-owned")
    scopes = LocalScopeStore(root)
    references = tuple(scopes.Create(ScopeSnapshot(name, workspace.workspace_id)).Reference()
                       for name in ("current", "previous"))
    store.Save(replace(workspace, scope_references=references))


def Retain(root, raw, *, scope="current", role="openapi-json", sourceId="openapi-import",
           sourceVersion="1", toolVersion=None, acknowledge=True):
    """Store exact benign bytes and, when selected, acknowledge the original manifest."""

    store = LocalWorkspaceStore(root)
    workspace = store.Open()
    source = EvidenceProvenance(workspace.workspace_id, f"scope:{scope}", sourceId,
                                sourceVersion, toolVersion, STAMP, STAMP)
    record = LocalEvidenceStore(root / "evidence").Put(raw, role, "application/json", source)

    if acknowledge:
        store.Save(replace(
            workspace,
            evidence_references=tuple(dict.fromkeys((*workspace.evidence_references,
                                                    record.reference))),
            evidence_record_references=(*workspace.evidence_record_references, record.evidence_id),
        ))

    return record


def ReviewArguments(root, record, comparison=None):
    """Select an acknowledged original and an optional independent comparison original."""

    arguments = ["api", "review-openapi", str(root), "--evidence", record.evidence_id]

    if comparison is not None:
        arguments.extend(("--compare-evidence", comparison.evidence_id))

    return arguments


def test_ReviewUsesOnlyCountedStructureAndReplaysAfterRelocation(tmp_path, capsys, monkeypatch):
    """Verify one original with inert concealed fields, offline and without writing state."""

    root = tmp_path / "owned"
    CreateWorkspace(root)
    raw = json.dumps({
        "openapi": "3.1.5",
        "info": {"title": PRIVATE_MARKER},
        "paths": {f"/{PRIVATE_MARKER}": {"$ref": f"https://example.invalid/{PRIVATE_MARKER}"}},
        "components": {"schemas": {PRIVATE_MARKER: {}}, "examples": {PRIVATE_MARKER: "x"},
                       "pathItems": {}},
        "servers": [{"url": f"https://example.invalid/{PRIVATE_MARKER}"}],
        "security": [],
        "webhooks": {},
        f"x-{PRIVATE_MARKER}": {"example": PRIVATE_MARKER},
    }).encode()
    record = Retain(root, raw)
    before = Files(root)

    def RefuseNetwork(*args):
        """Detect any attempted network access during the retained review."""

        pytest.fail("A document structure review attempted a network operation")

    monkeypatch.setattr(socket, "getaddrinfo", RefuseNetwork)
    monkeypatch.setattr(socket, "socket", RefuseNetwork)
    assert Main([*ReviewArguments(root, record), "--json"]) == 0, "OpenAPI review failed"
    output = capsys.readouterr().out
    result = json.loads(output)["inventory"]
    assert result["document_format"] == "json" and result["specification"] == "openapi-3.1", (
        "The report must identify the supported bounded format and specification family"
    )
    assert result["declared_sections"] == [
        "components", "info", "paths", "security", "servers", "webhooks",
    ], "Unknown fields must stay out of recognized section names"
    assert result["collection_counts"] == {
        "components.examples": 1, "components.pathItems": 0, "components.schemas": 1,
        "paths": 1, "security": 0, "servers": 1, "webhooks": 0,
    }, "The report must preserve direct declaration counts including present empty collections"
    assert result["source"]["sha256"] == hashlib.sha256(raw).hexdigest() and (
        result["source"]["evidence_id"] == record.evidence_id
    ), "The report must retain exact manifest and byte attribution"
    assert PRIVATE_MARKER not in output and "example.invalid" not in output, (
        "The report must exclude custom names and all original source values"
    )
    assert Files(root) == before, "The review changed the source workspace"
    relocated = tmp_path / "relocated"
    shutil.copytree(root, relocated)
    assert Main([*ReviewArguments(relocated, record), "--json"]) == 0, "Relocated review failed"
    assert capsys.readouterr().out == output and Files(relocated) == before, (
        "Replay must produce identical output without changing the relocated workspace"
    )


def test_ComparisonPreservesIndependentOriginalsAndStructuralEquality(tmp_path, capsys):
    """Compare counts across different scopes and distinguish structure from byte identity."""

    root = tmp_path / "owned"
    CreateWorkspace(root)
    old = Retain(root, b'{"openapi":"3.0.1","info":{},"paths":{"/old":{}}}', scope="previous")
    new = Retain(root, b'{"openapi":"3.0.2","info":{},"paths":{"/new":{}}}')
    swagger = Retain(root, b'{"swagger":"2.0","info":{},"paths":{},"definitions":{"a":{}}}')
    before = Files(root)

    assert Main([*ReviewArguments(root, old, new), "--json"]) == 0, "Paired review failed"
    output = capsys.readouterr().out
    result = json.loads(output)["inventory"]
    assert result["structure_equal"] is True and result["kind"] == "openapi-structure-comparison", (
        "Different original values and patch releases must not change the aggregate projection"
    )
    assert result["baseline"]["source"]["scope_reference"] == "scope:previous" and (
        result["comparison"]["source"]["scope_reference"] == "scope:current"
        and result["baseline"]["source"]["evidence_id"] == old.evidence_id
        and result["comparison"]["source"]["evidence_id"] == new.evidence_id
        and result["baseline"]["source"]["sha256"] != result["comparison"]["source"]["sha256"]
    ), "Each side must retain its independent manifest, original bytes and scope attribution"
    assert "/old" not in output and "/new" not in output, "Original path keys escaped the counts"

    assert Main([*ReviewArguments(root, new, swagger), "--json"]) == 0, "Swagger comparison failed"
    different = json.loads(capsys.readouterr().out)["inventory"]
    assert different["structure_equal"] is False and different["comparison"]["specification"] == (
        "swagger-2.0"
    ), "Different groups of sections or format families must not report equal structure"
    assert different["comparison"]["collection_counts"] == {"paths": 0, "definitions": 1}, (
        "Swagger comparison miscounted standard declared sections"
    )
    assert Main(ReviewArguments(root, new, swagger)) == 0 and capsys.readouterr().out == (
        "api.review-openapi: succeeded\nstructure_equal: False\n"
    ), "The plain text comparison must expose the same structural decision"
    assert Files(root) == before, "The comparison altered retained state"


@pytest.mark.parametrize("separateManifest", [False, True])
def test_ComparisonPreservesSelectedManifestsWhenBothSidesShareBytes(
    tmp_path, capsys, separateManifest,
):
    """Keep distinct acquisitions attributable while checking their common stored file."""

    root = tmp_path / "owned"
    CreateWorkspace(root)
    raw = b'{"openapi":"3.1.0","paths":{}}'
    baseline = Retain(root, raw)
    comparison = Retain(root, raw, scope="previous") if separateManifest else baseline
    before = Files(root)

    assert Main([*ReviewArguments(root, baseline, comparison), "--json"]) == 0, (
        "Two equivalent selections must be valid without requiring distinct byte storage"
    )
    result = json.loads(capsys.readouterr().out)["inventory"]
    assert result["structure_equal"] is True, "Identical originals must compare equally"
    assert result["baseline"]["source"]["evidence_id"] == baseline.evidence_id and (
        result["comparison"]["source"]["evidence_id"] == comparison.evidence_id
    ), "Sharing a file must preserve each explicitly selected acquisition identity"
    assert Files(root) == before, "The comparison altered retained state"


@pytest.mark.parametrize(("version", "field", "valid", "invalid"), [
    ({"openapi": "3.1.0"}, "info", {"title": PRIVATE_MARKER, "version": "1"}, []),
    ({"openapi": "3.0.3"}, "externalDocs", {"url": "https://example.invalid"}, False),
    ({"swagger": "2.0"}, "host", "example.invalid", {}),
    ({"swagger": "2.0"}, "basePath", "/", []),
    ({"openapi": "3.1.0"}, "jsonSchemaDialect", "urn:fixture:dialect", 8),
])
def test_ReviewRefusesInvalidJsonKindOfDeclaredMetadata(
    tmp_path, capsys, version, field, valid, invalid,
):
    """Reject an invalid declared section before it can compare as equal to a valid one."""

    root = tmp_path / "owned"
    CreateWorkspace(root)
    common = version | {"paths": {}, "info": {"title": PRIVATE_MARKER, "version": "1"}}
    original = Retain(root, json.dumps(common | {field: valid}).encode())
    malformed = Retain(root, json.dumps(common | {field: invalid}).encode(), scope="previous")
    before = Files(root)

    assert Main([*ReviewArguments(root, original), "--json"]) == 0, "Valid metadata was refused"
    output = capsys.readouterr().out
    assert field in json.loads(output)["inventory"]["declared_sections"], (
        "Valid metadata must still contribute its section name"
    )
    assert PRIVATE_MARKER not in output and "example.invalid" not in output, (
        "Validated metadata values must stay out of the report"
    )

    for selected, comparison in ((malformed, None), (original, malformed), (malformed, original)):
        status = Main([*ReviewArguments(root, selected, comparison), "--json"])
        outcome = json.loads(capsys.readouterr().out)
        assert status == 4 and outcome["inventory"] is None and outcome["failure"] == "document", (
            "Malformed declared metadata must refuse the entire report without a partial result"
        )

    assert Files(root) == before, "Reviewing malformed metadata changed the retained workspace"


@pytest.mark.parametrize("raw", [
    b"\xff", b"{\"openapi\":\"3.1.0\",\"paths\":", b'{"openapi":"4.0.0"}',
    b'{"openapi":"3.1.0","paths":[]}', b'{"swagger":"2.0","produces":{}}',
    b'{"openapi":"3.1.0","components":[]}',
    b'{"openapi":"3.1.0","components":{"schemas":[]}}',
    b'{"openapi":"3.1.0","x-private":[' + b"[" * 40 + b"0" + b"]" * 41 + b"}",
])
def test_ComparisonRejectsUnsupportedSecondDocumentWithoutPartialOutput(tmp_path, capsys, raw):
    """Return a fixed failure without printing even a valid first projection."""

    root = tmp_path / "owned"
    CreateWorkspace(root)
    old = Retain(root, b'{"openapi":"3.1.0","info":{}}')
    invalid = Retain(root, raw)
    before = Files(root)

    assert Main([*ReviewArguments(root, old, invalid), "--json"]) == 4, (
        "An invalid original was accepted"
    )
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["inventory"] is None and outcome["failure"] == "document", (
        "The failure must omit all original data and both tentative summaries"
    )
    assert Files(root) == before, "The refused comparison altered retained state"


@pytest.mark.parametrize("options,raw", [
    ({"acknowledge": False}, b'{"openapi":"3.1.0"}'),
    ({"role": "graphql-introspection"}, b'{"openapi":"3.1.0"}'),
    ({"sourceId": "other-import"}, b'{"openapi":"3.1.0"}'),
    ({"sourceVersion": "2"}, b'{"openapi":"3.1.0"}'),
    ({"toolVersion": "decoy-tool"}, b'{"openapi":"3.1.0"}'),
    ({}, b" " * (MAX_OPENAPI_BYTES + 1)),
])
def test_RefusesUnsupportedOriginalAttributionBeforeAnyByteRead(
    tmp_path, capsys, monkeypatch, options, raw,
):
    """Enforce nominal provenance, acknowledgement and byte limit before reading content."""

    root = tmp_path / "owned"
    CreateWorkspace(root)
    record = Retain(root, raw, **options)

    def UnexpectedRead(*args):
        """Catch any eager read of the refused original bytes."""

        pytest.fail("Unsupported attribution was not rejected before original byte access")

    monkeypatch.setattr(LocalEvidenceStore, "Read", UnexpectedRead)
    assert Main([*ReviewArguments(root, record), "--json"]) == 4, "Invalid attribution was accepted"
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["failure"] == "integrity" and outcome["inventory"] is None, (
        "The projection must be absent when original custody cannot be verified"
    )


def test_SecondOriginalCorruptionDoesNotYieldAPartialComparison(tmp_path, capsys):
    """Verify digest integrity of the second original after both selections preflight."""

    root = tmp_path / "owned"
    CreateWorkspace(root)
    baseline = Retain(root, b'{"openapi":"3.1.0","paths":{}}')
    comparison = Retain(root, b'{"swagger":"2.0","paths":{}}')
    (root / "evidence" / comparison.reference.locator).write_bytes(
        b" " * comparison.reference.size_bytes,
    )
    assert Main([*ReviewArguments(root, baseline, comparison), "--json"]) == 4, (
        "A same-length change to the original must fail verified review"
    )
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["failure"] == "integrity" and outcome["inventory"] is None, (
        "The command must not emit the valid first projection for a corrupt pair"
    )


@pytest.mark.parametrize("remove", [False, True])
def test_ComparisonRefusesAnEarlierOriginalChangedDuringTheLastRead(
    tmp_path, capsys, monkeypatch, remove,
):
    """Keep both selected original files bound through the end of one review."""

    root = tmp_path / "owned"
    CreateWorkspace(root)
    baseline = Retain(root, b'{"openapi":"3.1.0","paths":{}}')
    comparison = Retain(root, b'{"swagger":"2.0","paths":{}}')
    blob = root / "evidence" / baseline.reference.locator
    before = Files(root)
    read = LocalEvidenceStore.Read
    changed = False

    def ReadAndChangeBaseline(store, reference):
        """Mutate already read test evidence while the command reads the last original."""

        nonlocal changed
        data = read(store, reference)

        if reference == comparison.reference:
            if remove:
                blob.unlink()

            else:
                replacement = tmp_path / "replacement"
                replacement.write_bytes(b" " * baseline.reference.size_bytes)
                replacement.replace(blob)

            changed = True

        return data

    monkeypatch.setattr(LocalEvidenceStore, "Read", ReadAndChangeBaseline)
    status = Main([*ReviewArguments(root, baseline, comparison), "--json"])
    result = json.loads(capsys.readouterr().out)
    assert changed and status == 4 and result["failure"] == "integrity", (
        "A changed earlier original must refuse the pair even after its bytes were verified"
    )
    assert result["inventory"] is None, "A failed paired review must publish no inventory"
    locator = str(blob.relative_to(root))

    if remove:
        del before[locator]

    else:
        before[locator] = b" " * baseline.reference.size_bytes

    assert Files(root) == before, "The review altered retained state beyond the test mutation"
