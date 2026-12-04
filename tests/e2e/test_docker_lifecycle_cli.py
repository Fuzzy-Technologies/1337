# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Review acknowledged Docker lifecycle diagnostics through the installed console."""

from __future__ import annotations

import hashlib
import json

from fuzzy1337.model import CanonicalModelJson, LocalModelStore
from fuzzy1337.reporting import ReportSnapshot
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.e2e.test_runtime_cli import Console, ConsoleContext, Import


def ImportLifecycle(parent):
    """Import owned inspect bytes with both recorded and unknown lifecycle fields."""

    context = ConsoleContext(parent)
    _, _, _, evidence, source = context
    first, second = json.loads(source.read_bytes())
    first["RestartCount"] = 0
    first["State"].update(Restarting=False, Paused=True, OOMKilled=True,
                          Error="SYNTHETIC_STATE_ERROR")
    first["State"]["Health"]["Log"] = [{"Output": "SYNTHETIC_HEALTH_LOG\nordinary text"}]
    first["Config"]["Env"] = ["SYNTHETIC_CREDENTIAL=fixture"]
    second["RestartCount"] = 9007199254740991
    second["State"] = {"Status": "paused", "Restarting": None}
    original = json.dumps([second, first]).encode("utf-8")
    source.write_bytes(original)
    status, outcome = Import(parent, context)
    assert status == 0 and outcome["workspace_commit"] == "confirmed", (
        "The original must be acknowledged by the installed command before review"
    )
    record = evidence.Get(outcome["evidence_id"])
    assert evidence.Read(record.reference) == original, "Review input must retain exact raw bytes"

    return context, original, record


def FileBytes(root):
    """Record all bytes under the test-owned workspace to detect review writes."""

    return {path.relative_to(root): path.read_bytes()
            for path in root.rglob("*") if path.is_file()}


def test_InstalledDockerLifecycleProjectsExactPortableDiagnostics(tmp_path):
    """Source order, explicit values and custody remain readable after portable replay."""

    context, original, record = ImportLifecycle(tmp_path)
    root, _, host, _, source = context
    before = FileBytes(root)
    args = ["runtime", "review-docker-lifecycle", str(root), "--evidence", record.evidence_id,
            "--json"]
    status, outcome = Console(tmp_path, args)
    assert status == 0 and outcome["command"] == "runtime.review-docker-lifecycle" and (
        outcome["status"] == "succeeded"
    ), "The installed route must review the exact acknowledged source"
    inventory = outcome["inventory"]
    saved = LocalModelStore(root).Open()
    workspace = LocalWorkspaceStore(root).Open()
    sourceFact = next(item for item in saved.observations if item.kind == "runtime-import-source")
    assert {key: value for key, value in inventory.items() if key != "containers"} == {
        "schema_version": 1,
        "workspace_id": workspace.workspace_id,
        "workspace_revision": workspace.revision,
        "model_revision": saved.revision,
        "snapshot_sha256": ReportSnapshot(saved).SnapshotDigest(),
        "inspect_record_reference": record.evidence_id,
        "inspect_source_sha256": hashlib.sha256(original).hexdigest(),
        "inspect_source_observation_reference": sourceFact.Reference(),
        "inspect_host_reference": host.Reference(),
        "inspect_scope_reference": "scope:owned",
        "container_count": 2,
    }, "The review must bind this original and its exact saved owners"
    containers = {item.attributes["container_id"]: item.Reference() for item in saved.objects
                  if item.attributes.get("asset_type") == "container"}
    rows = inventory["containers"]
    assert [(row["source_index"], row["container_reference"]) for row in rows] == [
        (0, containers["b" * 64]), (1, containers["a" * 64]),
    ], "Rows must follow original array positions instead of canonical identifier order"
    image = next(item for item in saved.objects if item.attributes.get("asset_type") == "image")
    relations = {(item.source_reference, item.target_reference): item.Reference()
                 for item in saved.relations}

    for row in rows:
        container = row["container_reference"]
        assert row["host_containment_relation_reference"] == relations[
            host.Reference(), container
        ], "The review must retain the saved host containment"
        assert row["image_use_relation_reference"] == relations[
            image.Reference(), container
        ], "The review must retain the saved configured image-use relation"

    assert rows[0]["reported_status"] == "paused" and rows[0]["lifecycle"] == {
        "reported_restart_count": {"value": 9007199254740991, "source_pointer": "/0/RestartCount"},
        "reported_restarting": None,
        "reported_paused": None,
        "reported_oom_killed": None,
    }, "Missing or null flags must stay unknown even when a status is reported"
    assert rows[1]["reported_running"] is True and rows[1]["reported_health"] == "healthy", (
        "Existing reported state must stay attributable to this original"
    )
    assert rows[1]["lifecycle"] == {
        "reported_restart_count": {"value": 0, "source_pointer": "/1/RestartCount"},
        "reported_restarting": {"value": False, "source_pointer": "/1/State/Restarting"},
        "reported_paused": {"value": True, "source_pointer": "/1/State/Paused"},
        "reported_oom_killed": {"value": True, "source_pointer": "/1/State/OOMKilled"},
    }, "The review must keep zero and explicit booleans at their exact source positions"
    modelBytes = CanonicalModelJson(saved.ToDict())
    assert all(field.encode("utf-8") not in modelBytes for field in rows[1]["lifecycle"]), (
        "Lifecycle diagnostics must never enter the canonical v1 model"
    )
    assert "SYNTHETIC_" not in json.dumps(outcome) and b"SYNTHETIC_" not in modelBytes, (
        "Raw logs, errors and environment values must stay out of normalized output"
    )

    moved = tmp_path / "Relocated Inspect Workspace"
    root.rename(moved)
    source.unlink()
    status, replayed = Import(tmp_path, (moved, *context[1:]), evidence_id=record.evidence_id)
    assert status == 0 and replayed["created"] == replayed["updated"] == 0, (
        "Replaying an existing v1 original with these fields must remain a no-op"
    )
    args[2] = str(moved)
    status, relocated = Console(tmp_path, args)
    assert status == 0 and relocated == outcome, "Relocation must preserve verified diagnostics"
    assert FileBytes(moved) == before, "Review or replay changed saved owner or evidence bytes"


def test_InstalledDockerLifecycleRejectsUnacknowledgedMalformedAndMissingEvidence(tmp_path):
    """Missing owner bytes and invalid selections yield fixed, non-mutating refusals."""

    context, original, record = ImportLifecycle(tmp_path)
    root, _, _, evidence, _ = context
    arguments = ["runtime", "review-docker-lifecycle", str(root), "--evidence"]
    status, rejected = Console(tmp_path, [*arguments, "SYNTHETIC_BAD_SELECTOR", "--json"])
    assert status == 2 and rejected["failure"] == "configuration", "Malformed selector passed"
    assert "SYNTHETIC_" not in json.dumps(rejected), "Refusal exposed the invalid selector"
    status, rejected = Console(tmp_path, [
        *arguments, "sha256:" + record.reference.sha256, "--json",
    ])
    assert status == 4 and rejected["failure"] == "integrity" and rejected["inventory"] is None, (
        "An original blob hash cannot substitute for its acknowledged acquisition manifest"
    )

    blob = root / "evidence" / record.reference.locator
    badBytes = original.replace(b"SYNTHETIC_STATE_ERROR", b"SYNTHETIC_STATE_OTHER")
    assert len(badBytes) == len(original) and badBytes != original, (
        "The tampered blob must exercise more than the byte-length check"
    )
    blob.write_bytes(badBytes)
    manifest = evidence.StoragePath(("records", record.evidence_id[7:] + ".json"))
    arguments.extend([record.evidence_id, "--json"])

    for rejectedPath in (None, blob, manifest):
        if rejectedPath is not None:
            rejectedPath.unlink()

        before = FileBytes(root)
        status, rejected = Console(tmp_path, arguments)
        assert status == 4 and rejected == {
            "schema_version": 1,
            "command": "runtime.review-docker-lifecycle",
            "status": "failed",
            "inventory": None,
            "failure": "integrity",
        }, "A tampered or missing original must refuse the entire review"
        assert FileBytes(root) == before, "Review refusal modified evidence or other owner bytes"

        if rejectedPath == blob:
            blob.write_bytes(original)
