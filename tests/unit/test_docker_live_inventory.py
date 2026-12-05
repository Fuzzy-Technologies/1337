# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Exercise actual fixed subprocess, scope, source identity and retained inventory behavior."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import sys
from dataclasses import replace

import pytest

from fuzzy1337.adapters import ImpactLevel, SerializeContract
from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.policy import CapabilityPermission, ImpactPolicy
from fuzzy1337.runtime_commands import RunRuntimeCommands
from fuzzy1337.scope import AuthorizationState, LocalScopeStore, ScopeAuthorization, Target
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.runtime_helpers import Context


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

    root, state, _, _, _ = context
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
            "--expected-revision", str(state.revision), "--expected-workspace-revision",
            str(LocalWorkspaceStore(root).Open().revision), "--approve-local-read"]


@pytest.mark.skipif(sys.platform != "linux", reason="local Unix Docker capability is Linux-only")
@pytest.mark.parametrize("case", ["ok", "denied", "wrong-id", "failed",
                                  "wrong-bytes", "bad-socket", "private-output"])
def test_OwnedContainerCapture(case, tmp_path):
    """A selected fixture command cannot promote denied, mismatched or failed acquisition."""

    context = Context(tmp_path)
    root, _, _, _, source = context
    row = json.loads(source.read_text())[0]
    selected = row["Id"]

    if case == "wrong-id":
        row["Id"] = "9" * 64

    if case == "private-output":
        row["Config"]["Env"] = ["REDACTION_SENTINEL"]

    marker = tmp_path / "called"
    docker = tmp_path / "docker"
    docker.write_text(f"#!{sys.executable}\n"
        "import pathlib,sys\n"
        f"assert sys.argv[5:7] == ['container', 'inspect'] and sys.argv[-1] == {selected!r}\n"
        f"pathlib.Path({str(marker)!r}).touch()\n"
        f"print({json.dumps([row])!r})\n"
        f"sys.exit({int(case == 'failed')})\n", encoding="utf-8")
    docker.chmod(0o700)
    endpoint = tmp_path / "daemon"
    os.mknod(endpoint, stat.S_IFSOCK | 0o600)
    fields = Fields(context, docker, endpoint, selected)

    if case == "wrong-bytes":
        fields[fields.index("--docker-sha256") + 1] = "0" * 64

    if case == "bad-socket":
        endpoint.unlink()
        endpoint.touch()

    arguments = Authorize(context, fields, tmp_path, granted=case != "denied")
    status, result = Invoke(arguments)

    if case != "ok":
        assert status == (3 if case == "denied" else 4) and result["status"] == "failed"
        assert marker.exists() == (case in ("wrong-id", "failed", "private-output"))
        assert "receipt" not in result, "Invalid runtime output has no successful capture receipt"

        return

    assert status == 0 and result["status"] == "succeeded", result
    workspace = LocalWorkspaceStore(root).Open()
    evidence = LocalEvidenceStore(root / "evidence")
    receipt = evidence.Get(result["receipt"])
    details = json.loads(evidence.Read(receipt.reference))
    inventory = evidence.Get(details["inventory_manifest"])
    assert {receipt.evidence_id, inventory.evidence_id} <= set(workspace.evidence_record_references)
    assert receipt.provenance.execution.exit_code == 0 and receipt.provenance.invocation_sha256
    assert details["container_id"] == selected
    assert details["stdout_sha256"] == inventory.reference.sha256
    assert json.loads(evidence.Read(inventory.reference)) == [row]
    assert not list(root.glob("docker-inventory-*")), "Owned private runtime scratch must close"
