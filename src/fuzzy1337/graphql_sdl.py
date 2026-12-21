# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Review typed GraphQL root declarations from retained SDL originals."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, cast

from fuzzy1337.api_commands import ReviewRetainedApiEvidence, ReviewRetainedApiEvidenceSelections
from fuzzy1337.evidence import EvidenceProvenance
from fuzzy1337.graphql_import import (
    MAX_GRAPHQL_MEMBERS,
    MAX_GRAPHQL_OPERATIONS,
    MAX_GRAPHQL_TYPE_DEPTH,
    GraphQlName,
)
from fuzzy1337.runtime_commands import RuntimeFailure

if TYPE_CHECKING:
    from graphql import GraphQLField, GraphQLType, NameNode

__all__ = ["ViewRetainedGraphQlSdl"]

_MAX_BYTES = 128 * 1024
_MAX_TOKENS = 4096
_MAX_DEFINITIONS = 128
_INVALID_SCHEMA = "GraphQL SDL is outside the supported declaration profile"
_ROLE = "graphql-sdl"
_SOURCE_ID = "inventory.graphql-sdl"
_MEDIA_TYPE = "text/plain"
_COMPARISON_FIELDS = ("root_type", "type", "arguments")


def SdlCoordinate(name: NameNode) -> dict[str, int]:
    """Locate a declared name in the original SDL.

    Args:
        name: Parsed name token with source location information.

    Returns:
        One-based line and column in the original document.
    """

    location = name.loc

    if location is None:
        raise ValueError(_INVALID_SCHEMA)

    return {"line": location.start_token.line, "column": location.start_token.column}


def SdlTypeExpression(graphType: GraphQLType) -> str:
    """Render a bounded type with its list and nullability wrappers.

    Args:
        graphType: Resolved input or output type from the validated schema.

    Returns:
        Declaration spelling such as `[Book!]!`.
    """

    from graphql import GraphQLList, GraphQLNamedType, GraphQLNonNull

    named = graphType
    depth = 0

    while isinstance(named, (GraphQLList, GraphQLNonNull)):
        depth += 1

        if depth > MAX_GRAPHQL_TYPE_DEPTH:
            raise ValueError(_INVALID_SCHEMA)

        named = named.of_type

    if not isinstance(named, GraphQLNamedType):
        raise ValueError(_INVALID_SCHEMA)

    GraphQlName(named.name)

    return str(graphType)


def DescribeSdlField(name: str, field: GraphQLField) -> dict[str, object]:
    """Describe a root field from its exact original declaration.

    Args:
        name: Name declared on the schema's root type.
        field: Resolved SDL field with its original parser node.

    Returns:
        Field and argument types, default presence and source coordinates.
    """

    definition = field.ast_node

    if definition is None or len(field.args) > MAX_GRAPHQL_MEMBERS:
        raise ValueError(_INVALID_SCHEMA)

    arguments = []

    for argumentName, argument in field.args.items():
        original = argument.ast_node

        if original is None:
            raise ValueError(_INVALID_SCHEMA)

        arguments.append({
            "name": GraphQlName(argumentName),
            "type": SdlTypeExpression(argument.type),
            "has_default": original.default_value is not None,
            "source_coordinate": SdlCoordinate(original.name),
        })

    return {
        "name": GraphQlName(name),
        "type": SdlTypeExpression(field.type),
        "arguments": arguments,
        "source_coordinate": SdlCoordinate(definition.name),
    }


def DescribeSdl(raw: bytes, _source: EvidenceProvenance) -> dict[str, object]:
    """Parse one schema document and project its original root operation declarations.

    Args:
        raw: Exact verified UTF-8 bytes from the selected original.
        _source: Original acquisition provenance retained by the caller.

    Returns:
        Detached operation metadata without source literals or executable documents.
    """

    try:
        from graphql import GraphQLError, build_ast_schema, parse, validate_schema
        from graphql.language import ExecutableDefinitionNode

    except ModuleNotFoundError as error:
        if error.name != "graphql":
            raise

        raise RuntimeFailure("dependency") from None

    try:
        document = parse(raw.decode("utf-8"), max_tokens=_MAX_TOKENS)

        if len(document.definitions) > _MAX_DEFINITIONS or any(
            isinstance(definition, ExecutableDefinitionNode) for definition in document.definitions
        ):
            raise ValueError(_INVALID_SCHEMA)

        schema = build_ast_schema(document)

        if validate_schema(schema):
            raise ValueError(_INVALID_SCHEMA)

        operations: list[dict[str, object]] = []

        for kind, root in (("query", schema.query_type), ("mutation", schema.mutation_type),
                           ("subscription", schema.subscription_type)):
            if root is None:
                continue

            if len(operations) + len(root.fields) > MAX_GRAPHQL_OPERATIONS:
                raise ValueError(_INVALID_SCHEMA)

            rootType = GraphQlName(root.name)
            operations.extend({
                "kind": kind, "root_type": rootType, **DescribeSdlField(name, field),
            } for name, field in root.fields.items())

        return {"kind": "graphql-sdl-inventory", "operation_count": len(operations),
                "operations": operations}

    except (GraphQLError, TypeError, ValueError, RecursionError):
        # Parser errors retain the SDL source and can include a private type name.
        pass

    raise ValueError(_INVALID_SCHEMA)


def ViewRetainedGraphQlSdl(workspaceRoot: Path, evidenceId: str) -> dict[str, object]:
    """Read one registered SDL acquisition without contacting or mutating an API.

    Args:
        workspaceRoot: Existing workspace that acknowledges the original evidence.
        evidenceId: Exact saved manifest identity for the original schema bytes.

    Returns:
        Versioned review inventory with the original acquisition and typed operations.
    """

    return ReviewRetainedApiEvidence(
        workspaceRoot, evidenceId, role=_ROLE, sourceId=_SOURCE_ID, mediaType=_MEDIA_TYPE,
        maximum=_MAX_BYTES, describe=DescribeSdl,
    )


def IndexSdlOperations(inventory: dict[str, object]) -> dict[str, dict[str, object]]:
    """Index root declarations for comparison without retaining source coordinates.

    Args:
        inventory: A verified projection from the existing retained SDL parser.

    Returns:
        Declaration shapes indexed by operation kind and field name.
    """

    operations: dict[str, dict[str, object]] = {}

    for operation in cast(list[dict[str, object]], inventory["operations"]):
        arguments = cast(list[dict[str, object]], operation["arguments"])
        fields = [
            {"name": arg["name"], "type": arg["type"], "has_default": arg["has_default"]}
            for arg in sorted(arguments, key=lambda arg: cast(str, arg["name"]))
        ]
        identity = f'{operation["kind"]}:{operation["name"]}'
        operations[identity] = {
            "identity": identity,
            "kind": operation["kind"],
            "name": operation["name"],
            "root_type": operation["root_type"],
            "type": operation["type"],
            "arguments": fields,
        }

    return operations


def CompareSdlOperations(inventories: tuple[dict[str, object], ...]) -> dict[str, object]:
    """Compare root declaration shapes independently of ordering and coordinates.

    Args:
        inventories: Two verified projections in baseline and comparison order.

    Returns:
        Ordered structural differences and original acquisition metadata for both sources.
    """

    baseline, comparison = inventories
    oldOperations = IndexSdlOperations(baseline)
    newOperations = IndexSdlOperations(comparison)
    added = [newOperations[key] for key in sorted(newOperations.keys() - oldOperations.keys())]
    removed = [oldOperations[key] for key in sorted(oldOperations.keys() - newOperations.keys())]
    changed = []

    for identity in sorted(oldOperations.keys() & newOperations.keys()):
        old, new = oldOperations[identity], newOperations[identity]
        fields = [field for field in _COMPARISON_FIELDS if old[field] != new[field]]

        if fields:
            changed.append({
                "identity": identity,
                "changed_fields": fields,
                "baseline": {field: old[field] for field in fields},
                "comparison": {field: new[field] for field in fields},
            })

    return {
        "schema_version": 1,
        "kind": "graphql-sdl-operation-comparison",
        "workspace_id": baseline["workspace_id"],
        "workspace_revision": baseline["workspace_revision"],
        "baseline_source": baseline["source"],
        "comparison_source": comparison["source"],
        "added_count": len(added),
        "removed_count": len(removed),
        "changed_count": len(changed),
        "added": added,
        "removed": removed,
        "changed": changed,
    }


def CompareRetainedGraphQlSdl(
    workspaceRoot: Path, baselineId: str, comparisonId: str,
) -> dict[str, object]:
    """Compare the declared root fields from two acknowledged SDL acquisitions.

    Args:
        workspaceRoot: Existing workspace that acknowledges both original manifests.
        baselineId: Exact saved manifest identity selected as the baseline.
        comparisonId: Exact saved manifest identity selected for comparison.

    Returns:
        Versioned structural differences and separate verified provenance for both sources.
    """

    return ReviewRetainedApiEvidenceSelections(
        workspaceRoot, (baselineId, comparisonId), role=_ROLE, sourceId=_SOURCE_ID,
        mediaType=_MEDIA_TYPE, maximum=_MAX_BYTES, describe=DescribeSdl,
        compose=CompareSdlOperations,
    )
