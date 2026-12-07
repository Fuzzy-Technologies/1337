# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Exercise the saved SDL profile through actual workspace, evidence and CLI owners."""

from __future__ import annotations

import builtins
import json
import socket
import traceback

import pytest

from fuzzy1337.cli import Main
from fuzzy1337.evidence import EvidenceIntegrityError
from fuzzy1337.graphql_sdl import ViewRetainedGraphQlSdl
from tests.api_import_helpers import Files
from tests.unit.test_grpc_inventory import Retain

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
