# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Bounded read-only declaration inventory from retained gRPC descriptor evidence."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import cast

from fuzzy1337.api_commands import ReviewRetainedApiEvidence, ReviewRetainedApiEvidenceSelections
from fuzzy1337.evidence import RejectManifestConstant, UniqueManifestObject

__all__ = ["ViewRetainedGrpcInventory"]

_ROLE = "grpc-descriptor-set"
_SOURCE_ID = "inventory.grpc-descriptor"
_MAX_BYTES = 256 * 1024
_MAX_FILES = 64
_MAX_SERVICES = 128
_MAX_METHODS = 512
_INVALID_DESCRIPTOR = "gRPC descriptor set is outside the declaration profile"
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_QUALIFIED = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
_MESSAGE_TYPE = re.compile(r"\.[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
_FILE_FIELDS = frozenset({
    "name", "package", "dependency", "publicDependency", "weakDependency", "optionDependency",
    "messageType", "enumType", "service", "extension", "options", "sourceCodeInfo", "syntax",
    "edition",
})
_SERVICE_FIELDS = frozenset({"name", "method", "options"})
_METHOD_FIELDS = frozenset({
    "name", "inputType", "outputType", "clientStreaming", "serverStreaming", "options",
})
_COMPARISON_FIELDS = ("input_type", "output_type", "streaming_mode")
_STREAMING_MODE = {
    (False, False): "unary",
    (True, False): "client-streaming",
    (False, True): "server-streaming",
    (True, True): "bidirectional-streaming",
}


def DeclarationFields(
    value: object, accepted: frozenset[str], required: frozenset[str],
) -> dict[str, object]:
    """Validate a declaration object with a closed set of accepted member names.

    Args:
        value: JSON value at the expected declaration position.
        accepted: Allowed member names for this declaration type.
        required: Member names that must be present in this profile.

    Returns:
        The admitted descriptor fields.
    """

    if type(value) is not dict or not required <= value.keys() <= accepted:
        raise ValueError(_INVALID_DESCRIPTOR)

    return value


def DeclarationRows(value: object, maximum: int) -> list[object]:
    """Bound a repeated descriptor field.

    Args:
        value: Repeated field value or default empty list.
        maximum: Remaining descriptor budget for this array.

    Returns:
        The admitted JSON array.
    """

    if type(value) is not list or len(value) > maximum:
        raise ValueError(_INVALID_DESCRIPTOR)

    return value


def DescriptorIdentifier(value: object, pattern: re.Pattern[str], maximum: int) -> str:
    """Validate one bounded protobuf declaration name.

    Args:
        value: String from one declared package, service, method, or message type.
        pattern: Exact admitted name syntax.
        maximum: Maximum length in ASCII characters.

    Returns:
        The unchanged declared name.
    """

    if type(value) is not str or len(value) > maximum or pattern.fullmatch(value) is None:
        raise ValueError(_INVALID_DESCRIPTOR)

    return value


def DescribeMethod(value: object, service: str, pointer: str) -> tuple[str, dict[str, object]]:
    """Project one method's inert declaration and original source coordinate.

    Args:
        value: MethodDescriptorProto JSON object.
        service: Validated qualified service declaration name.
        pointer: Position of the method in the retained descriptor.

    Returns:
        Method name and detached declaration metadata.
    """

    fields = DeclarationFields(
        value, _METHOD_FIELDS, frozenset({"name", "inputType", "outputType"}),
    )
    name = DescriptorIdentifier(fields["name"], _NAME, 64)
    client = fields.get("clientStreaming", False)
    server = fields.get("serverStreaming", False)

    if type(client) is not bool or type(server) is not bool:
        raise ValueError(_INVALID_DESCRIPTOR)

    return name, {
        "kind": "grpc-method",
        "identity": f"grpc:method:{service}.{name}",
        "name": name,
        "input_type": DescriptorIdentifier(fields["inputType"], _MESSAGE_TYPE, 256),
        "output_type": DescriptorIdentifier(fields["outputType"], _MESSAGE_TYPE, 256),
        "streaming_mode": _STREAMING_MODE[client, server],
        "source_pointer": pointer,
    }


def DescribeDeclarations(raw: bytes) -> dict[str, object]:
    """Read bounded ProtoJSON service declarations without resolving message types.

    Args:
        raw: Verified UTF-8 bytes within the retained profile's size ceiling.

    Returns:
        Ordered services, methods and counts for the selected original.
    """

    try:
        decoded = json.loads(
            raw.decode("utf-8"), object_pairs_hook=UniqueManifestObject,
            parse_constant=RejectManifestConstant,
        )

    except (ValueError, RecursionError):
        # Decoder exceptions can retain the complete original bytes or JSON text.
        decoded = None

    setFields = frozenset({"file"})
    fileSet = DeclarationFields(decoded, setFields, setFields)
    files = DeclarationRows(fileSet["file"], _MAX_FILES)

    if not files:
        raise ValueError(_INVALID_DESCRIPTOR)

    services: dict[str, dict[str, object]] = {}
    methodCount = 0

    for fileIndex, fileValue in enumerate(files):
        fileFields = DeclarationFields(fileValue, _FILE_FIELDS, frozenset())
        package = fileFields.get("package", "")
        prefix = "" if package == "" else DescriptorIdentifier(package, _QUALIFIED, 192) + "."
        fileServices = DeclarationRows(fileFields.get("service", []), _MAX_SERVICES - len(services))

        for serviceIndex, serviceValue in enumerate(fileServices):
            serviceFields = DeclarationFields(serviceValue, _SERVICE_FIELDS, frozenset({"name"}))
            service = prefix + DescriptorIdentifier(serviceFields["name"], _NAME, 64)
            pointer = f"/file/{fileIndex}/service/{serviceIndex}"

            if service in services:
                raise ValueError(_INVALID_DESCRIPTOR)

            methods: dict[str, dict[str, object]] = {}
            declarations = DeclarationRows(
                serviceFields.get("method", []), _MAX_METHODS - methodCount,
            )

            for methodIndex, methodValue in enumerate(declarations):
                method, declaration = DescribeMethod(
                    methodValue, service, f"{pointer}/method/{methodIndex}",
                )

                if method in methods:
                    raise ValueError(_INVALID_DESCRIPTOR)

                methods[method] = declaration

            methodCount += len(methods)
            services[service] = {
                "kind": "grpc-service",
                "identity": f"grpc:service:{service}",
                "name": service,
                "source_pointer": pointer,
                "methods": [methods[name] for name in sorted(methods)],
            }

    return {
        "service_count": len(services),
        "method_count": methodCount,
        "services": [services[name] for name in sorted(services)],
    }


def ViewRetainedGrpcInventory(workspaceRoot: Path, evidenceId: str) -> dict[str, object]:
    """Verify one registered descriptor acquisition and project its declarations read-only.

    Args:
        workspaceRoot: Explicit existing workspace that retains the selected original.
        evidenceId: Exact acknowledged manifest identity in sha256:<lowercase digest> form.

    Returns:
        Schema-one declaration inventory with original bytes identified by digest.

    Raises:
        EvidenceError: The selected evidence is missing, unregistered, or inconsistent.
        ValueError: A workspace, scope, or descriptor violates the supported profile.
        OSError: An existing owner or source cannot be read.
    """

    return ReviewRetainedApiEvidence(
        workspaceRoot, evidenceId, role=_ROLE, sourceId=_SOURCE_ID, maximum=_MAX_BYTES,
        describe=lambda raw, _: DescribeDeclarations(raw),
    )


def IndexGrpcMethodDeclarations(inventory: dict[str, object]) -> dict[str, dict[str, object]]:
    """Index already validated method declarations by their qualified identities.

    Args:
        inventory: An inventory produced by the retained gRPC descriptor review.

    Returns:
        The original projected declaration records indexed by method identity.
    """

    methods = {}

    for service in cast(list[dict[str, object]], inventory["services"]):
        for declaration in cast(list[dict[str, object]], service["methods"]):
            methods[cast(str, declaration["identity"])] = declaration

    return methods


def _IndexServiceCoordinates(inventory: dict[str, object]) -> dict[str, dict[str, object]]:
    """Keep service declaration identity and position without nested method records.

    Args:
        inventory: A verified retained gRPC descriptor projection.

    Returns:
        Service declarations indexed by qualified identity.
    """

    fields = ("kind", "identity", "name", "source_pointer")

    return {
        cast(str, service["identity"]): {field: service[field] for field in fields}
        for service in cast(list[dict[str, object]], inventory["services"])
    }


def CompareGrpcMethodDeclarations(
    inventories: tuple[dict[str, object], ...],
) -> dict[str, object]:
    """Compose the declaration comparison of the baseline and comparison inventories.

    Args:
        inventories: Exactly two verified projections, in baseline and comparison order.

    Returns:
        Ordered method and service membership differences with both original acquisitions.
    """

    baseline, comparison = inventories
    oldServices = _IndexServiceCoordinates(baseline)
    newServices = _IndexServiceCoordinates(comparison)
    addedServices = [newServices[key] for key in sorted(newServices.keys() - oldServices.keys())]
    removedServices = [oldServices[key] for key in sorted(oldServices.keys() - newServices.keys())]
    oldMethods = IndexGrpcMethodDeclarations(baseline)
    newMethods = IndexGrpcMethodDeclarations(comparison)
    added = [newMethods[identity] for identity in sorted(newMethods.keys() - oldMethods.keys())]
    removed = [oldMethods[identity] for identity in sorted(oldMethods.keys() - newMethods.keys())]
    changed = []

    for identity in sorted(oldMethods.keys() & newMethods.keys()):
        old, new = oldMethods[identity], newMethods[identity]
        fields = [field for field in _COMPARISON_FIELDS if old[field] != new[field]]

        if fields:
            changed.append({
                "identity": identity,
                "changed_fields": fields,
                "baseline": old,
                "comparison": new,
            })

    return {
        "schema_version": 1,
        "kind": "grpc-method-comparison",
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
        "service_changes": {
            "added_count": len(addedServices),
            "removed_count": len(removedServices),
            "added": addedServices,
            "removed": removedServices,
        },
    }


def CompareRetainedGrpcInventory(
    workspaceRoot: Path, baselineId: str, comparisonId: str,
) -> dict[str, object]:
    """Compare method declaration metadata from two acknowledged originals.

    Args:
        workspaceRoot: Existing workspace that acknowledges both selected sources.
        baselineId: Manifest identity used as the baseline.
        comparisonId: Manifest identity compared with the baseline.

    Returns:
        Ordered declaration differences and original provenance for both sources.
    """

    return ReviewRetainedApiEvidenceSelections(
        workspaceRoot, (baselineId, comparisonId), role=_ROLE, sourceId=_SOURCE_ID,
        maximum=_MAX_BYTES, describe=lambda raw, _: DescribeDeclarations(raw),
        compose=CompareGrpcMethodDeclarations,
    )
