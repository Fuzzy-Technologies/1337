# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Exercise actual fixed subprocess, scope, source identity and retained inventory behavior."""

from __future__ import annotations

import json
import os
import stat
import sys

import pytest

from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.docker_live_helpers import Authorize, Fields, Invoke
from tests.runtime_helpers import Context


@pytest.mark.skipif(sys.platform != "linux", reason="local Unix Docker capability is Linux-only")
@pytest.mark.parametrize("case", ["ok", "denied", "wrong-id", "failed",
                                  "wrong-bytes", "bad-socket", "private-output", "private-user",
                                  "private-health", "private-mount", "private-port", "invalid-port",
                                  "bad-image"])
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

    if case == "private-user":
        row["Config"]["User"] = {"credentials": "REDACTION_SENTINEL"}

    if case == "private-health":
        row["State"]["Health"]["Status"] = ["REDACTION_SENTINEL"]

    if case == "private-mount":
        row["Mounts"][-1]["Source"] = {"nested": "REDACTION_SENTINEL"}

    if case == "private-port":
        row["Config"]["ExposedPorts"] = {"1234/tcp": {"private": "REDACTION_SENTINEL"}}

    if case == "invalid-port":
        row["Config"]["ExposedPorts"] = {"private-marker": {}}

    if case == "bad-image":
        row["Image"] = "sha256:invalid"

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
    before = LocalWorkspaceStore(root).Open()
    evidenceFiles = {path for path in (root / "evidence").rglob("*") if path.is_file()}
    status, result = Invoke(arguments)

    if case != "ok":
        assert status == (3 if case == "denied" else 4) and result["status"] == "failed", (
            "Rejected capture must report its actual denial or provider failure"
        )
        assert marker.exists() == (case not in ("denied", "wrong-bytes", "bad-socket")), (
            "Authorization and material refusals must occur before launching Docker"
        )
        assert LocalWorkspaceStore(root).Open() == before, (
            "Failed capture must preserve the workspace revision and references"
        )
        remaining = {path for path in (root / "evidence").rglob("*") if path.is_file()}
        assert remaining == evidenceFiles, (
            "Rejected provider data must leave the evidence store untouched"
        )
        assert "receipt" not in result, "Invalid runtime output has no successful capture receipt"

        return

    assert status == 0 and result["status"] == "succeeded", result
    workspace = LocalWorkspaceStore(root).Open()
    evidence = LocalEvidenceStore(root / "evidence")
    receipt = evidence.Get(result["receipt"])
    details = json.loads(evidence.Read(receipt.reference))
    inventory = evidence.Get(details["inventory_manifest"])
    acknowledged = set(workspace.evidence_record_references)
    assert {receipt.evidence_id, inventory.evidence_id} <= acknowledged, (
        "A successful capture must persist both the inventory and its execution receipt"
    )
    assert receipt.provenance.execution.exit_code == 0 and receipt.provenance.invocation_sha256, (
        "The receipt must retain successful completion and the exact invocation digest"
    )
    assert details["container_id"] == selected, (
        "The capture receipt must identify the explicitly selected container"
    )
    assert details["stdout_sha256"] == inventory.reference.sha256, (
        "The receipt's stdout digest must match the retained inventory bytes"
    )
    assert json.loads(evidence.Read(inventory.reference)) == [row], (
        "The retained source must equal the provider's original selected fields"
    )
    assert not list(root.glob("docker-inventory-*")), "Owned private runtime scratch must close"
