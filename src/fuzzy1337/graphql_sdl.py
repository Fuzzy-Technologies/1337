# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Review typed GraphQL root declarations from one retained SDL original."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzzy1337.api_commands import ReviewRetainedApiEvidence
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
        workspaceRoot, evidenceId, role="graphql-sdl", sourceId="inventory.graphql-sdl",
        mediaType="text/plain", maximum=_MAX_BYTES, describe=DescribeSdl,
    )
