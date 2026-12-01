# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Create and reopen local workspaces and record scope metadata."""

from __future__ import annotations

import argparse
import ipaddress
import json
from collections.abc import Sequence
from pathlib import Path
from typing import NoReturn, TextIO
from urllib.parse import urlsplit

from fuzzy1337.evidence import EvidenceError, LocalEvidenceStore
from fuzzy1337.model import LocalModelStore, ObjectKind
from fuzzy1337.scope import (
    AuthorizationState,
    LocalScopeStore,
    ScopeAuthorization,
    ScopeSnapshot,
    Target,
    TargetKind,
)
from fuzzy1337.workspace import (
    LocalWorkspaceStore,
    WorkspaceBusyError,
    WorkspaceConfiguration,
    WorkspaceConflictError,
    WorkspaceState,
)


class ProductArgumentParser(argparse.ArgumentParser):
    """Keep rejected product arguments out of diagnostic output as well as shell history."""

    def Error(self, message: str) -> NoReturn:
        """Reject malformed arguments without reflecting unknown credential-bearing values.

        Args:
            message: Untrusted argparse diagnostic, deliberately excluded from output.

        Returns:
            This callback never returns; invalid arguments terminate command parsing.

        Raises:
            SystemExit: Usage and a generic actionable diagnostic exit with status two.
        """

        super().error("Invalid command arguments; use --help for explicit required inputs.")

    # argparse owns this callback name; implementation keeps project method naming.
    error = Error


def Endpoint(value: str) -> Target:
    """Accept only explicit literal-IP HTTP(S) paths without credential-bearing URL fields.

    Args:
        value: Operator-selected non-secret endpoint literal.

    Returns:
        Canonical typed URL target; no name resolution or network request occurs.

    Raises:
        ValueError: The URL contains a hostname, query, fragment or credential field.
    """

    parsed = urlsplit(value)

    if (
        parsed.query or parsed.fragment
        or parsed.username is not None or parsed.password is not None
    ):
        raise ValueError("discovery URL must not contain queries, fragments or credentials")

    ipaddress.ip_address(parsed.hostname or "")

    return Target(TargetKind.URL, value)


def WriteJson(output: TextIO, document: object) -> None:
    """Write one complete strict JSON line with immediate presentation flushing.

    Args:
        output: Operator output stream.
        document: Detached machine-readable fields without raw evidence contents.
    """

    output.write(json.dumps(document, sort_keys=True, allow_nan=False) + "\n")
    output.flush()


def CreateWorkspace(path: Path, workspaceId: str, displayName: str) -> dict[str, object]:
    """Initialize existing workspace/model stores without authorizing or contacting targets.

    Args:
        path: New workspace root beneath an existing operator-owned parent.
        workspaceId: Durable lowercase workspace identifier.
        displayName: Non-secret display metadata.

    Returns:
        Created authoritative metadata with initialized empty model.
    """

    store = LocalWorkspaceStore(path)
    state = store.Create(WorkspaceConfiguration(displayName), workspaceId)
    LocalModelStore(store.root).Create()

    return state.ToDict()


def VerifyWorkspaceEvidence(workspace: WorkspaceState, evidence: LocalEvidenceStore) -> None:
    """Verify every retained raw reference and acquisition without inferring collection authority.

    Args:
        workspace: Existing authoritative references and owning workspace identity.
        evidence: Existing immutable store under the workspace's evidence partition.

    Raises:
        ValueError: An acquisition belongs to another workspace.
        EvidenceError: A raw reference or acquisition fails actual byte/manifest verification.
    """

    for reference in workspace.evidence_references:
        evidence.Read(reference)

    for recordId in workspace.evidence_record_references:
        record = evidence.Get(recordId)

        if record.provenance.workspace_id != workspace.workspace_id:
            raise ValueError("retained evidence belongs to another workspace")

        evidence.Read(record.reference)


def OpenWorkspace(path: Path) -> dict[str, object]:
    """Reopen and verify the existing shared model and every retained evidence acquisition.

    Args:
        path: Existing operator-owned workspace root.

    Returns:
        Detached authoritative metadata and finite model/evidence counts.

    Raises:
        ValueError: Evidence belongs to another workspace or integrity is inconsistent.
        EvidenceError: An acquisition or raw content cannot be independently verified.
    """

    store = LocalWorkspaceStore(path)
    workspace = store.Open()
    model = LocalModelStore(store.root).Open()
    evidence = LocalEvidenceStore(store.root / "evidence")

    VerifyWorkspaceEvidence(workspace, evidence)

    return {
        "schema_version": 1,
        "workspace": workspace.ToDict(),
        "model_revision": model.revision,
        "object_counts": {kind.value: len(model.Objects(kind)) for kind in ObjectKind},
        "relation_count": len(model.relations),
        "verified_evidence_records": len(workspace.evidence_record_references),
    }


def CreateScope(path: Path, arguments: argparse.Namespace) -> dict[str, object]:
    """Record supplied targets/rules and explicit consent without inferring any approval.

    Args:
        path: Existing initialized workspace root.
        arguments: Parsed finite targets, actor, consent and validity fields.

    Returns:
        Created scope document, including unknown consent when no grant was supplied.
    """

    workspaceStore = LocalWorkspaceStore(path)
    workspace = workspaceStore.Open()
    targets = tuple(Endpoint(value) for value in arguments.allow_url) + tuple(
        Target(TargetKind.IP, value) for value in arguments.allow_ip
    ) + tuple(
        Target(TargetKind.ARTIFACT, value) for value in arguments.allow_artifact
    )
    exclusions = tuple(Endpoint(value) for value in arguments.exclude_url) + tuple(
        Target(TargetKind.IP, value) for value in arguments.exclude_ip
    ) + tuple(
        Target(TargetKind.ARTIFACT, value) for value in arguments.exclude_artifact
    )

    if not targets or len(targets) + len(exclusions) > 64:
        raise ValueError("scope must supply between one and 64 explicit rules")

    authorization = ScopeAuthorization(
        AuthorizationState.GRANTED if arguments.grant_consent else AuthorizationState.UNKNOWN,
        arguments.owner, arguments.consent_reference, arguments.valid_from, arguments.valid_until,
    )

    snapshot = ScopeSnapshot(
        arguments.id, workspace.workspace_id, authorization, targets=targets, allow=targets,
        exclusions=exclusions,
    )

    snapshot = LocalScopeStore(workspaceStore.root).Create(snapshot)

    return snapshot.ToDict()


def CommandParser(command: str) -> argparse.ArgumentParser:
    """Build only the selected namespace's explicit local product commands.

    Args:
        command: Canonical workspace or scope namespace.

    Returns:
        Parser for the selected local storage operation.
    """

    parser = ProductArgumentParser(prog=f"1337 {command}")
    actions = parser.add_subparsers(dest="action", required=True)

    if command == "workspace":
        create = actions.add_parser("create", help="Create a workspace and empty shared model.")
        create.add_argument("path", type=Path)
        create.add_argument("--id", required=True)
        create.add_argument("--name", required=True)
        actions.add_parser("open", help="Verify retained workspace/model/evidence.").add_argument(
            "path", type=Path,
        )

    elif command == "scope":
        create = actions.add_parser("create", help="Record explicit rules and operator consent.")
        create.add_argument("path", type=Path)
        create.add_argument("--id", required=True)
        create.add_argument("--allow-url", action="append", default=[])
        create.add_argument("--allow-ip", action="append", default=[])
        create.add_argument("--allow-artifact", action="append", default=[],
                            help="Explicit manifest-sha256:<lowercase-sha256> artifact target.")
        create.add_argument("--exclude-url", action="append", default=[])
        create.add_argument("--exclude-ip", action="append", default=[])
        create.add_argument("--exclude-artifact", action="append", default=[])
        create.add_argument("--grant-consent", action="store_true")
        create.add_argument("--owner")
        create.add_argument("--consent-reference")
        create.add_argument("--valid-from")
        create.add_argument("--valid-until")

    else:
        raise ValueError("unsupported local command namespace")

    return parser


def RunCommands(
    command: str, argv: Sequence[str], output: TextIO, *, jsonOutput: bool = False,
) -> int:
    """Execute local product commands with explicit safe machine and human output.

    Args:
        command: workspace or scope namespace.
        argv: Namespace arguments excluding global --json.
        output: Explicit presentation stream, shared by CLI and foreground shell.
        jsonOutput: Emit one JSON summary.

    Returns:
        Zero for success, two for invalid inputs, or four for storage failure.

    Raises:
        SystemExit: Command parsing rejects missing or ambiguous arguments or prints help.
    """

    parser = CommandParser(command)
    arguments = parser.parse_args(argv)

    if command == "scope" and arguments.grant_consent and not all((
        arguments.owner, arguments.consent_reference, arguments.valid_from, arguments.valid_until,
    )):
        parser.error("--grant-consent requires owner, consent reference and both validity bounds")

    try:
        if command == "workspace":
            document = (CreateWorkspace(arguments.path, arguments.id, arguments.name)
                        if arguments.action == "create" else OpenWorkspace(arguments.path))

        else:
            document = CreateScope(arguments.path, arguments)

    except ValueError:
        WriteJson(output, {"schema_version": 1, "state": "failed",
                           "failure": {"code": "invalid_configuration",
                                       "message": "Invalid local command inputs or state"}})

        return 2

    except (OSError, EvidenceError, WorkspaceBusyError, WorkspaceConflictError):
        WriteJson(output, {"schema_version": 1, "state": "failed",
                           "failure": {"code": "storage",
                                       "message": "Could not open, verify or save local state"}})

        return 4

    if jsonOutput:
        WriteJson(output, document)

    else:
        output.write(f"{command} {arguments.action}: succeeded\n")
        output.flush()

    return 0
