# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Bounded read-only declaration inventory from retained gRPC descriptor evidence."""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from fuzzy1337.evidence import (
    CheckStorageEntry,
    EvidenceError,
    EvidenceIntegrityError,
    LocalEvidenceStore,
    RejectManifestConstant,
    UniqueManifestObject,
)
from fuzzy1337.model import CanonicalModelJson
from fuzzy1337.runtime_commands import RuntimeFailure, RuntimePath
from fuzzy1337.scope import LocalScopeStore
from fuzzy1337.workspace import LocalWorkspaceStore

__all__ = ["ViewRetainedGrpcInventory"]

_ROLE = "grpc-descriptor-set"
_SOURCE_ID = "inventory.grpc-descriptor"
_MAX_BYTES = 256 * 1024
_MAX_FILES = 64
_MAX_SERVICES = 128
_MAX_METHODS = 512
_INVALID_DESCRIPTOR = "gRPC descriptor set is outside the declaration profile"
_MANIFEST_ID = re.compile(r"sha256:[0-9a-f]{64}")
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

    except (UnicodeError, ValueError, RecursionError) as error:
        raise ValueError(_INVALID_DESCRIPTOR) from error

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

    root = RuntimePath(workspaceRoot)
    workspaceStore = LocalWorkspaceStore(root)
    workspace = workspaceStore.Open()

    if type(evidenceId) is not str or evidenceId not in workspace.evidence_record_references:
        raise EvidenceIntegrityError("descriptor manifest is not registered in the workspace")

    store = LocalEvidenceStore(root / "evidence")
    record = store.ReadManifest(evidenceId)
    reference, source = record.reference, record.provenance

    if (
        reference not in workspace.evidence_references or reference.role != _ROLE
        or reference.media_type != "application/json" or not 1 <= reference.size_bytes <= _MAX_BYTES
        or source.workspace_id != workspace.workspace_id
        or source.scope_reference not in workspace.scope_references
        or not source.scope_reference.startswith("scope:")
        or source.source_id != _SOURCE_ID
        or source.invocation_sha256 is not None or source.execution is not None
    ):
        raise EvidenceIntegrityError("descriptor acquisition context does not match the workspace")

    scopeId = source.scope_reference.removeprefix("scope:")
    scopeStore = LocalScopeStore(root)
    scope = scopeStore.Open(scopeId)
    path = store.StoragePath(("blobs", "sha256", reference.sha256))
    metadata = CheckStorageEntry(path, directory=False)

    if metadata.st_nlink != 1 or metadata.st_size != reference.size_bytes:
        raise EvidenceIntegrityError("descriptor bytes do not match the recorded physical source")

    declarations = DescribeDeclarations(store.Read(reference))

    if workspaceStore.Open() != workspace or scopeStore.Open(scopeId) != scope:
        raise EvidenceIntegrityError("descriptor registration changed during the review")

    return {
        "schema_version": 1,
        "workspace_id": workspace.workspace_id,
        "workspace_revision": workspace.revision,
        "source": {
            "evidence_id": record.evidence_id,
            "sha256": reference.sha256,
            "size_bytes": reference.size_bytes,
            "scope_reference": source.scope_reference,
            "source_id": source.source_id,
            "source_version": source.source_version,
            "tool_version": source.tool_version,
            "started_at": source.started_at,
            "finished_at": source.finished_at,
        },
        **declarations,
    }


def RunGrpcReview(
    parser: argparse.ArgumentParser, arguments: Sequence[str], output: TextIO, *, jsonOutput: bool,
) -> int:
    """Run the retained declaration product route with fixed refusal categories.

    Args:
        parser: Existing offline API grammar with value-free diagnostics.
        arguments: Explicit local workspace and registered evidence selection.
        output: Caller-owned CLI or shell summary stream.
        jsonOutput: Emit the complete schema-one declaration inventory in JSON.

    Returns:
        Zero on success, two on syntax refusal, four on local failure, or 130 on interruption.
    """

    outcome: dict[str, object] = {
        "schema_version": 1, "command": "api.review-grpc", "status": "failed",
        "inventory": None, "failure": None,
    }
    status = 4
    inventory = None

    try:
        options = parser.parse_args(arguments)

        if _MANIFEST_ID.fullmatch(options.evidence) is None:
            raise RuntimeFailure("configuration", 2)

        inventory = ViewRetainedGrpcInventory(options.workspace, options.evidence)

    except RuntimeFailure as error:
        outcome["failure"], status = error.category, error.status

    except KeyboardInterrupt:
        outcome["failure"], status = "interrupted", 130

    except EvidenceError:
        outcome["failure"] = "integrity"

    except (OSError, ValueError):
        outcome["failure"] = "descriptor"

    else:
        outcome.update(status="succeeded", inventory=inventory)
        status = 0

    if jsonOutput:
        output.write(CanonicalModelJson(outcome).decode("utf-8") + "\n")

    elif inventory is None:
        output.write(f"api.review-grpc: failed\nfailure: {outcome['failure']}\n")

    else:
        output.write(
            f"api.review-grpc: succeeded\nservices: {inventory['service_count']}\n"
            f"methods: {inventory['method_count']}\n"
        )

    return status
