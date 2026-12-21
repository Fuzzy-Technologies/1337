# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Exercise the saved SDL profile through actual workspace, evidence and CLI owners."""

from __future__ import annotations

import builtins
import json
import socket
import traceback
from dataclasses import replace
from io import StringIO

import pytest

from fuzzy1337 import graphql_sdl as graphqlSdl
from fuzzy1337.cli import Main
from fuzzy1337.evidence import EvidenceIntegrityError
from fuzzy1337.graphql_sdl import ViewRetainedGraphQlSdl
from fuzzy1337.shell import InteractiveShell
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.api_import_helpers import Files
from tests.unit.test_grpc_inventory import AddRetained, Retain

SOURCE_ID = "inventory.graphql-sdl"
SCHEMA = b'''schema { query: Catalog mutation: Editor subscription: Updates }
type Catalog {
  "Keep the description private."
  books(term: String = "discarded default", filter: Filter): [Book!]!
}
extend type Catalog { available: Boolean! }
input Filter { shelf: Shelf }
enum Shelf { REFERENCE FICTION }
type Book { title: String! }
type Editor { rename(title: String!): Book }
type Updates { arrivals: Book! }
'''


def RetainSdl(root, raw=SCHEMA, **overrides):
    """Store and acknowledge one selected original using the existing evidence test owner."""

    return Retain(root, raw, **({"role": "graphql-sdl", "mediaType": "text/plain",
                                "source_id": SOURCE_ID} | overrides))


def test_ReviewTypedDeclarationsAndOriginalLocations(tmp_path, monkeypatch):
    """Verify declared roots, extended fields, wrappers and value-free provenance."""

    root = tmp_path / "source"
    record = RetainSdl(root)
    before = Files(root)

    def RefuseNetwork(*args, **kwargs):
        """Fail if an offline SDL review attempts to reach a service."""

        pytest.fail("The SDL inventory attempted a network operation")

    monkeypatch.setattr(socket, "getaddrinfo", RefuseNetwork)
    monkeypatch.setattr(socket, "socket", RefuseNetwork)
    inventory = ViewRetainedGraphQlSdl(root, record.evidence_id)
    assert inventory["operation_count"] == 4, "Each declared root field must be represented once"
    assert inventory["source"]["sha256"] == record.reference.sha256, (
        "The result must carry the original content digest"
    )
    assert inventory["source"]["evidence_id"] == record.evidence_id, (
        "Identical source bytes must not substitute for the selected acquisition identity"
    )
    assert inventory["operations"] == [
        {"kind": "query", "root_type": "Catalog", "name": "books", "type": "[Book!]!",
         "source_coordinate": {"line": 4, "column": 3}, "arguments": [
             {"name": "term", "type": "String", "has_default": True,
              "source_coordinate": {"line": 4, "column": 9}},
             {"name": "filter", "type": "Filter", "has_default": False,
              "source_coordinate": {"line": 4, "column": 45}},
         ]},
        {"kind": "query", "root_type": "Catalog", "name": "available", "type": "Boolean!",
         "source_coordinate": {"line": 6, "column": 23}, "arguments": []},
        {"kind": "mutation", "root_type": "Editor", "name": "rename", "type": "Book",
         "source_coordinate": {"line": 10, "column": 15}, "arguments": [
             {"name": "title", "type": "String!", "has_default": False,
              "source_coordinate": {"line": 10, "column": 22}},
         ]},
        {"kind": "subscription", "root_type": "Updates", "name": "arrivals", "type": "Book!",
         "source_coordinate": {"line": 11, "column": 16}, "arguments": []},
    ], "The typed inventory must agree with the independently declared schema coordinates"
    rendered = json.dumps(inventory)
    assert "discarded default" not in rendered and "Keep the description" not in rendered, (
        "Descriptions and default literals are outside the review projection"
    )
    assert Files(root) == before, "Review must preserve all existing saved bytes"


def test_ReviewProductRouteIsStableAfterRelocation(tmp_path, capsys):
    """Run the command through the product entry point with a moved acquisition."""

    original = tmp_path / "original"
    record = RetainSdl(original, b"type Query { available: Boolean! }")
    arguments = ["api", "review-graphql-sdl", str(original), "--evidence", record.evidence_id]
    assert Main(["--json", *arguments]) == 0, "The saved schema CLI route must succeed"
    before = capsys.readouterr().out
    arguments[2] = str(original.rename(tmp_path / "elsewhere"))
    assert Main(["--json", *arguments]) == 0, "A moved original must retain the same identity"
    assert capsys.readouterr().out == before, "Relocation changed the declared schema review"
    assert Main(arguments) == 0, "The installed terminal command must render the count"
    assert capsys.readouterr().out == "api.review-graphql-sdl: succeeded\noperations: 1\n", (
        "The terminal summary must contain only the selected declaration count"
    )


@pytest.mark.parametrize("raw", [
    b"type Query { a: String }\xff",
    b"type Query { field: MissingType }",
    b"type Query { seen: String } query PrivateQuery { seen }",
    b"type Book { title: String }",
    b"type Query { same: String same: String }",
    b"type Query { value: [[[[[String!]!]!]!]!]! }",
    b"type Query {" + b" ".join(f"v{i}: String".encode() for i in range(33)) + b"}",
    b"type Query { f(" + b" ".join(f"v{i}: Int".encode() for i in range(33)) + b"): Int}",
    b"type Query { f: String } " + b" ".join(f"scalar T{i}".encode() for i in range(128)),
    b"type Query { f: String } " + b" ".join(f"scalar T{i}".encode() for i in range(2500)),
])
def test_ReviewRefusesUnsupportedOrInvalidSchema(tmp_path, capsys, raw):
    """Reject invalid, executable, oversized or ambiguous SDL with one sanitized outcome."""

    root = tmp_path / "workspace"
    record = RetainSdl(root, raw)
    assert Main(["--json", "api", "review-graphql-sdl", str(root),
                 "--evidence", record.evidence_id]) == 4, "Invalid SDL appeared to succeed"
    assert json.loads(capsys.readouterr().out) == {
        "schema_version": 1, "command": "api.review-graphql-sdl", "status": "failed",
        "inventory": None, "failure": "schema",
    }, "A refusal must avoid reflecting original text or returning a partial inventory"


@pytest.mark.parametrize("raw", [
    b"type Query { private_schema_marker:",
    b"type Query { item: private_schema_marker }",
    b"private_schema_marker\xff",
])
def test_RejectedSdlKeepsParserSourceOutOfPublicErrors(tmp_path, raw):
    """Retained-source review omits parser errors carrying the original text, bytes or type."""

    root = tmp_path / "workspace"
    record = RetainSdl(root, raw)
    before = Files(root)

    with pytest.raises(ValueError) as caught:
        ViewRetainedGraphQlSdl(root, record.evidence_id)

    assert str(caught.value) == "GraphQL SDL is outside the supported declaration profile", (
        "The SDK refusal should use the fixed SDL diagnostic"
    )
    assert caught.value.__cause__ is None and caught.value.__context__ is None, (
        "A parser error exposes the original SDL document or rejected type"
    )
    assert "private_schema_marker" not in "".join(traceback.format_exception(caught.value)), (
        "The public traceback must omit rejected source data"
    )
    assert Files(root) == before, "Reviewing an invalid original must preserve evidence custody"


@pytest.mark.parametrize("overrides", [
    {"role": "grpc-descriptor-set"}, {"mediaType": "application/json"},
    {"source_id": "inventory.grpc-descriptor"}, {"registerReference": False},
])
def test_ReviewRefusesWrongOriginalCustody(tmp_path, overrides):
    """Accept only the registered source role, type, producer and reference."""

    root = tmp_path / "workspace"
    record = RetainSdl(root, **overrides)

    with pytest.raises(EvidenceIntegrityError):
        ViewRetainedGraphQlSdl(root, record.evidence_id)


def test_ReviewBoundsBytesBeforeReading(tmp_path, monkeypatch):
    """Reject a larger registered original before reading its bytes."""

    root = tmp_path / "workspace"
    record = RetainSdl(root, b" " * (128 * 1024 + 1))

    def RefuseRead(*args, **kwargs):
        """Tripwire raw blob reads after size preflight."""

        pytest.fail("An oversized SDL original was opened")

    monkeypatch.setattr("fuzzy1337.api_commands.LocalEvidenceStore.Read", RefuseRead)

    with pytest.raises(EvidenceIntegrityError):
        ViewRetainedGraphQlSdl(root, record.evidence_id)


def test_ReviewOptionalDependencyHasFixedRefusal(tmp_path, capsys, monkeypatch):
    """Keep the default package usable when the optional SDL parser is absent."""

    root = tmp_path / "workspace"
    record = RetainSdl(root)
    originalImport = builtins.__import__

    def RefuseGraphQl(name, *args, **kwargs):
        """Simulate a package installed without its SDL extra."""

        if name == "graphql":
            raise ModuleNotFoundError("GraphQL library missing", name="graphql")

        return originalImport(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", RefuseGraphQl)
    assert Main(["--json", "api", "review-graphql-sdl", str(root),
                 "--evidence", record.evidence_id]) == 4, "Missing parser must refuse the command"
    assert json.loads(capsys.readouterr().out)["failure"] == "dependency", (
        "A missing optional dependency must remain distinguishable from a bad schema"
    )


def ComparisonArguments(root, baseline, comparison):
    """Build the CLI selection for two exact retained manifest identities."""

    return ["api", "review-graphql-sdl", str(root), "--evidence", baseline.evidence_id,
            "--compare-evidence", comparison.evidence_id]


def AddSdl(root, raw, **overrides):
    """Acknowledge another SDL source without replacing an earlier manifest."""

    return AddRetained(root, raw, **({"role": "graphql-sdl", "mediaType": "text/plain",
                                    "source_id": SOURCE_ID} | overrides))


def test_CompareRetainsBothOriginalsAndReportsOnlyRootShapeChanges(tmp_path, capsys, monkeypatch):
    """Exercise an offline comparison with changed wrappers, argument shapes and root kinds."""

    root = tmp_path / "source"
    baseline = RetainSdl(root, b"""
        schema { query: Catalog mutation: Editor }
        type Catalog {
            old: String
            books(search: String = "baseline literal", first: Int!, shelf: ID): [String!]!
        }
        type Editor { books: String }
    """)
    comparison = AddSdl(root, b"""
        schema { query: CatalogV2 mutation: Editor }
        type Editor { books: String }
        type CatalogV2 {
            "Private candidate description"
            books(shelf: ID, first: Int = 3, search: String = "candidate literal"): [String!]
            new: String!
        }
    """, scopeId="comparison")
    before = Files(root)
    arguments = ComparisonArguments(root, baseline, comparison)

    def RefuseNetwork(*args, **kwargs):
        """Tripwire any network use from the comparison entry point."""

        pytest.fail("The SDL comparison attempted a network operation")

    monkeypatch.setattr(socket, "getaddrinfo", RefuseNetwork)
    monkeypatch.setattr(socket, "socket", RefuseNetwork)
    assert Main(["--json", *arguments]) == 0, "Both registered originals must be comparable"
    rendered = capsys.readouterr().out
    result = json.loads(rendered)["inventory"]
    assert result["kind"] == "graphql-sdl-operation-comparison", (
        "The comparison must identify its distinct schema-one result kind"
    )
    assert result["workspace_revision"] == LocalWorkspaceStore(root).Open().revision, (
        "The result must carry the single verified workspace basis"
    )

    for label, record in (("baseline_source", baseline), ("comparison_source", comparison)):
        source = result[label]
        assert (source["evidence_id"], source["sha256"], source["scope_reference"]) == (
            record.evidence_id, record.reference.sha256, record.provenance.scope_reference,
        ), "Each comparison side must retain the exact acquisition and scope"

    assert result["added"] == [
        {"identity": "query:new", "kind": "query", "name": "new", "root_type": "CatalogV2",
         "type": "String!", "arguments": []},
    ] and result["removed"] == [
        {"identity": "query:old", "kind": "query", "name": "old", "root_type": "Catalog",
         "type": "String", "arguments": []},
    ], "Declared additions and removals must retain their exact normalized shapes"
    assert result["changed"] == [
        {"identity": "query:books", "changed_fields": ["root_type", "type", "arguments"],
         "baseline": {"root_type": "Catalog", "type": "[String!]!", "arguments": [
             {"name": "first", "type": "Int!", "has_default": False},
             {"name": "search", "type": "String", "has_default": True},
             {"name": "shelf", "type": "ID", "has_default": False},
         ]},
         "comparison": {"root_type": "CatalogV2", "type": "[String!]", "arguments": [
             {"name": "first", "type": "Int", "has_default": True},
             {"name": "search", "type": "String", "has_default": True},
             {"name": "shelf", "type": "ID", "has_default": False},
         ]}},
    ], "Shared names across operation kinds must stay distinct"
    assert all(value not in rendered for value in ("source_coordinate", "baseline literal",
        "candidate literal", "Private candidate description")), (
        "Only structural metadata may appear in the comparison"
    )
    assert Files(root) == before, "Read-only comparison must preserve the workspace bytes"
    arguments[2] = str(root.rename(tmp_path / "relocated"))
    assert Main(["--json", *arguments]) == 0 and capsys.readouterr().out == rendered, (
        "Relocating the two originals must preserve the exact result"
    )
    assert Main(arguments) == 0, "The terminal path must also accept the explicit comparison"
    assert capsys.readouterr().out == (
        "api.review-graphql-sdl: succeeded\nadded: 1\nremoved: 1\nchanged: 1\n"
    ), "The text mode must report all three comparison counts"


def test_CompareIgnoresCoordinatesOrderingAndDefaultValues(tmp_path, capsys):
    """Treat reordered declarations and different default literals as unchanged shapes."""

    root = tmp_path / "source"
    baseline = RetainSdl(root, b'''
        type Query { search(a: String = "baseline", b: Boolean): String other: Int }
    ''')
    comparison = AddSdl(root, b'''
        # A shifted declaration
        type Query {
            other: Int
            search(b: Boolean, a: String = "comparison"): String
        }
    ''')
    assert Main(["--json", *ComparisonArguments(root, baseline, comparison)]) == 0, (
        "Valid reordered declarations must compare successfully"
    )
    result = json.loads(capsys.readouterr().out)["inventory"]
    assert result["baseline_source"]["sha256"] != result["comparison_source"]["sha256"], (
        "The equality oracle must use distinct original bytes"
    )
    assert result["added"] == result["removed"] == result["changed"] == [], (
        "Ordering, coordinates, comments and literal values are outside the comparison"
    )


@pytest.mark.parametrize("overrides,category,exitCode", [
    ({"registerManifest": False}, "integrity", 4),
    ({"role": "grpc-descriptor-set"}, "integrity", 4),
    ({"mediaType": "application/json"}, "integrity", 4),
    ({"badManifestSyntax": True}, "configuration", 2),
])
def test_CompareRefusesEitherUnadmittedSourceBeforeReadingOriginals(
    tmp_path, capsys, monkeypatch, overrides, category, exitCode,
):
    """Reject the entire comparison before opening either selected source."""

    root = tmp_path / "source"
    baseline = RetainSdl(root)
    options = dict(overrides)
    badManifestSyntax = options.pop("badManifestSyntax", False)
    comparison = AddSdl(root, b"type Query { item: String }", **options)
    arguments = ComparisonArguments(root, baseline, comparison)

    if badManifestSyntax:
        arguments[-1] = "not-a-manifest"

    before = Files(root)

    def RefuseRead(*args, **kwargs):
        """Tripwire any raw read before both selections pass admission."""

        pytest.fail("The comparison opened original bytes before complete admission")

    monkeypatch.setattr("fuzzy1337.api_commands.LocalEvidenceStore.Read", RefuseRead)
    assert Main(["--json", *arguments]) == exitCode, "An inadmissible original must refuse the pair"
    assert json.loads(capsys.readouterr().out) == {
        "schema_version": 1, "command": "api.review-graphql-sdl", "status": "failed",
        "inventory": None, "failure": category,
    }, "Failure must contain no partial comparison or source values"
    assert Files(root) == before, "Failed two-source admission must preserve workspace bytes"


def test_CompareMalformedSecondSourceReturnsNoPartialInventory(tmp_path, capsys):
    """Keep parsing failures on one side from exposing the already reviewed side."""

    root = tmp_path / "source"
    baseline = RetainSdl(root)
    comparison = AddSdl(root, b"type Query { field: SensitiveUnknownType }")
    before = Files(root)
    assert Main(["--json", *ComparisonArguments(root, baseline, comparison)]) == 4, (
        "Bad SDL on either side must refuse the comparison"
    )
    assert json.loads(capsys.readouterr().out) == {
        "schema_version": 1, "command": "api.review-graphql-sdl", "status": "failed",
        "inventory": None, "failure": "schema",
    }, "The parser failure must not reflect the private type or show the other source"
    assert Files(root) == before, "Failed parsing must not write workspace files"


def test_CompareRefusesChangedWorkspaceBasisAfterReading(tmp_path, capsys, monkeypatch):
    """Simulate a concurrent workspace revision change at the final ownership check."""

    root = tmp_path / "source"
    baseline = RetainSdl(root)
    comparison = AddSdl(root, b"type Query { item: String }")
    before = Files(root)
    originalCompare = graphqlSdl.CompareSdlOperations
    originalOpen = LocalWorkspaceStore.Open
    compared = False

    def CompareWithConcurrentRevision(inventories):
        """Mark the point after both originals have been read and composed."""

        nonlocal compared
        result = originalCompare(inventories)
        compared = True

        return result

    def ChangedAfterComparison(store):
        """Return a newer snapshot at the final ownership check."""

        snapshot = originalOpen(store)

        return replace(snapshot, revision=snapshot.revision + 1) if compared else snapshot

    monkeypatch.setattr(graphqlSdl, "CompareSdlOperations", CompareWithConcurrentRevision)
    monkeypatch.setattr(LocalWorkspaceStore, "Open", ChangedAfterComparison)
    assert Main(["--json", *ComparisonArguments(root, baseline, comparison)]) == 4, (
        "A changed basis must fail before returning the structural comparison"
    )
    assert compared and json.loads(capsys.readouterr().out) == {
        "schema_version": 1, "command": "api.review-graphql-sdl", "status": "failed",
        "inventory": None, "failure": "integrity",
    }, "Both manifests must remain on one verified workspace basis"
    assert Files(root) == before, "Comparison must not change workspace bytes"


def test_CompareHelpIsDiscoverableWithoutLocalState(capsys):
    """Advertise the explicit two-source syntax in the CLI and foreground shell."""

    assert Main(["api", "review-graphql-sdl", "--help"]) == 0, "API help must require no workspace"
    lines = capsys.readouterr().out.splitlines()
    line = next(line for line in lines if line.lstrip().startswith("review-graphql-sdl WORKSPACE"))
    assert "--compare-evidence sha256:MANIFEST" in line, "API help must advertise the selection"
    output = StringIO()
    shell = InteractiveShell(stdout=output)
    shell.onecmd("help api review-graphql-sdl")
    assert "--compare-evidence sha256:MANIFEST" in output.getvalue(), (
        "The foreground shell must advertise the same selection"
    )
