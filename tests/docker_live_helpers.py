# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Build owned source declarations and independent finite scope for Docker inventory tests."""

from __future__ import annotations

import hashlib
import io
import json
from dataclasses import replace

from fuzzy1337.adapters import ImpactLevel, SerializeContract
from fuzzy1337.model import LocalModelStore
from fuzzy1337.policy import CapabilityPermission, ImpactPolicy
from fuzzy1337.runtime_commands import RunRuntimeCommands
from fuzzy1337.scope import AuthorizationState, LocalScopeStore, ScopeAuthorization, Target
from fuzzy1337.workspace import LocalWorkspaceStore


def Invoke(arguments):
    """Call the installed-product dispatcher and decode its actual summary."""

    output = io.StringIO()
    status = RunRuntimeCommands(arguments, output, json_output=True)

    return status, json.loads(output.getvalue())


def Fields(context, docker, endpoint, container):
    """Select the immutable binary, one explicit container and the verified HOST."""

    root, _, anchor, _, _ = context

    digest = hashlib.sha256(docker.read_bytes()).hexdigest()

    return ["collect-docker", str(root), "--host", anchor.Reference(), "--container", container,
            "--docker", str(docker), "--docker-sha256", digest,
            "--socket", str(endpoint)]


def Authorize(context, fields, directory, *, granted=True):
    """Prepare exact scope and policy independently of product execution."""

    root, _, _, _, _ = context
    status, planned = Invoke([*fields, "--plan"])
    assert status == 0 and planned["status"] == "planned", "Pure source planning must succeed"
    target = Target.FromDict(planned["target"])
    registry = LocalScopeStore(root)
    scope = registry.Open("owned")
    grant = ScopeAuthorization(AuthorizationState.GRANTED, "authority:owner", "record:1")
    registry.Save(replace(scope, targets=(target,), allow=(target,), authorization=grant))
    policy = directory / "policy.json"
    permission = CapabilityPermission("runtime.docker-inspect", "inventory.docker-live",
        ImpactLevel.SAFE, ("local-docker-read",))
    policy.write_text(SerializeContract(ImpactPolicy("fixed", permissions=(permission,) if (
        granted) else ())), encoding="utf-8")

    return [*fields, "--scope", "owned", "--run", "run:inventory", "--owner", "owner:local",
            "--read-consent-reference", "record:read", "--policy", str(policy),
            "--expected-revision", str(LocalModelStore(root).Open().revision),
            "--expected-workspace-revision",
            str(LocalWorkspaceStore(root).Open().revision), "--approve-local-read"]
