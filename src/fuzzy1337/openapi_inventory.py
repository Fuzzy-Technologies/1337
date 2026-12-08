# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Read-only structural inventory of selected retained OpenAPI JSON originals."""

from __future__ import annotations

from pathlib import Path

from fuzzy1337.api_commands import ReviewRetainedApiEvidence, ReviewRetainedApiEvidenceSelections
from fuzzy1337.evidence import EvidenceProvenance
from fuzzy1337.openapi import MAX_OPENAPI_BYTES, DecodeApiDocument

__all__ = ["CompareRetainedOpenApi", "ViewRetainedOpenApi"]

_ROLE = "openapi-json"
_SOURCE_ID = "openapi-import"
_SHARED_SECTIONS = ("externalDocs", "info", "paths", "security", "tags")
_OPENAPI_SECTIONS = ("components", "servers")
_OPENAPI31_SECTIONS = ("jsonSchemaDialect", "webhooks")
_SWAGGER_SECTIONS = (
    "basePath", "consumes", "definitions", "host", "parameters", "produces",
    "responses", "schemes", "securityDefinitions",
)
_METADATA_TYPES = (
    ("externalDocs", dict), ("info", dict), ("basePath", str), ("host", str),
    ("jsonSchemaDialect", str),
)
_COMPONENT_MAPS = (
    "callbacks", "examples", "headers", "links", "parameters", "requestBodies",
    "responses", "schemas", "securitySchemes",
)
_STRUCTURE_FIELDS = (
    "document_format", "specification", "declared_sections", "collection_counts",
)


def _CountCollections(
    parent: dict[str, object], fields: tuple[str, ...],
    collectionType: type[list[object]] | type[dict[str, object]],
) -> dict[str, int]:
    """Count only present allowlisted collections, with no member names or values.

    Args:
        parent: Decoded JSON object holding the selected collections.
        fields: Fixed names of sections expected to contain collections.
        collectionType: Required collection shape for the supplied fields.

    Returns:
        Entry counts for the selected fields that are present.
    """

    counts = {}

    for field in fields:
        if field not in parent:
            continue

        collection = parent[field]

        if not isinstance(collection, collectionType):
            raise ValueError("a counted OpenAPI section has an invalid container")

        counts[field] = len(collection)

    return counts


def _DescribeOpenApi(raw: bytes, _source: EvidenceProvenance) -> dict[str, object]:
    """Project fixed section names and aggregate counts without resolving any references.

    Args:
        raw: Verified complete original bytes under the retained input cap.
        _source: Verified provenance passed by the retained evidence owner.

    Returns:
        The format, known declared sections and counts without original source values.
    """

    try:
        decoded = raw.decode("utf-8")

    except UnicodeError:
        decoded = None

    if decoded is None:
        raise ValueError("retained OpenAPI original must be UTF-8 JSON")

    document, version, legacy, _ = DecodeApiDocument(decoded)
    specification = "swagger-2.0" if legacy else f"openapi-{version[:3]}"
    isOpenApi31 = specification == "openapi-3.1"
    sections = _SHARED_SECTIONS + (_SWAGGER_SECTIONS if legacy else _OPENAPI_SECTIONS)
    maps: tuple[str, ...] = ("paths",)
    arrays: tuple[str, ...] = ("security", "tags")

    if legacy:
        maps += ("definitions", "parameters", "responses", "securityDefinitions")
        arrays += ("consumes", "produces", "schemes")

    else:
        arrays += ("servers",)

    if isOpenApi31:
        sections += _OPENAPI31_SECTIONS
        maps += ("webhooks",)

    if any(
        field in sections and field in document and not isinstance(document[field], fieldType)
        for field, fieldType in _METADATA_TYPES
    ):
        raise ValueError("an OpenAPI metadata section has an invalid JSON type")

    counts = _CountCollections(document, maps, dict) | _CountCollections(document, arrays, list)

    if "components" in document and not legacy:
        components = document["components"]

        if not isinstance(components, dict):
            raise ValueError("the OpenAPI components section must be an object")

        componentFields = _COMPONENT_MAPS + (("pathItems",) if isOpenApi31 else ())
        counts.update({f"components.{key}": value for key, value in
                       _CountCollections(components, componentFields, dict).items()})

    return {
        "kind": "openapi-structure", "document_format": "json", "specification": specification,
        "declared_sections": sorted(field for field in sections if field in document),
        "collection_counts": counts,
    }


def _CompareStructures(inventories: tuple[dict[str, object], ...]) -> dict[str, object]:
    """Compare only the aggregate projections and preserve both original acquisitions.

    Args:
        inventories: Two verified projections in caller-selected order.

    Returns:
        Both original acquisitions, their structure and whether the structures match.
    """

    baseline, comparison = inventories
    baselineShape = {key: baseline[key] for key in _STRUCTURE_FIELDS}
    comparisonShape = {key: comparison[key] for key in _STRUCTURE_FIELDS}

    return {
        "schema_version": 1,
        "kind": "openapi-structure-comparison",
        "workspace_id": baseline["workspace_id"],
        "workspace_revision": baseline["workspace_revision"],
        "baseline": {"source": baseline["source"], **baselineShape},
        "comparison": {"source": comparison["source"], **comparisonShape},
        "structure_equal": baselineShape == comparisonShape,
    }


def ViewRetainedOpenApi(workspaceRoot: Path, evidenceId: str) -> dict[str, object]:
    """Summarize one acknowledged original using its verified acquisition provenance.

    Args:
        workspaceRoot: Existing local workspace retaining the selected original.
        evidenceId: Exact acknowledged original manifest in sha256:digest form.

    Returns:
        Schema-one document structure with the original acquisition and digest.
    """

    return ReviewRetainedApiEvidence(
        workspaceRoot, evidenceId, role=_ROLE, sourceId=_SOURCE_ID, maximum=MAX_OPENAPI_BYTES,
        describe=_DescribeOpenApi, originalProfile=_ROLE,
    )


def CompareRetainedOpenApi(
    workspaceRoot: Path, baselineId: str, comparisonId: str,
) -> dict[str, object]:
    """Compare aggregate structure on one verified workspace basis.

    Args:
        workspaceRoot: Existing local workspace retaining both selected originals.
        baselineId: Exact acknowledged original baseline manifest.
        comparisonId: Exact acknowledged original comparison manifest.

    Returns:
        Schema-one paired structural summaries with each original independently attributed.
    """

    return ReviewRetainedApiEvidenceSelections(
        workspaceRoot, (baselineId, comparisonId), role=_ROLE, sourceId=_SOURCE_ID,
        maximum=MAX_OPENAPI_BYTES, describe=_DescribeOpenApi, compose=_CompareStructures,
        originalProfile=_ROLE,
    )
