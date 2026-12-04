# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Installed console evidence for the opt-in retained Kubernetes rollout view."""

from __future__ import annotations

import hashlib
import json

from fuzzy1337.model import CanonicalModelJson, LocalModelStore
from fuzzy1337.reporting import ReportSnapshot
from fuzzy1337.runtime_commands import RuntimeEvidenceStore
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.docker_helpers import FIXTURES
from tests.e2e.test_runtime_cli import Console, ConsoleContext, Import

_PROFILE = "kubernetes-list"
_ACTION = "review-kubernetes-rollout"
_COMMAND = f"runtime.{_ACTION}"
_ROLLOUT_FIXTURE = FIXTURES / "kubernetes-rollout.owned.v1.json"
_ROLLOUT_FIELDS = (
    "configured_replicas", "metadata_generation", "reported_observed_generation",
    "reported_replicas", "reported_updated_replicas", "reported_ready_replicas",
    "reported_available_replicas", "reported_current_replicas", "reported_unavailable_replicas",
)


def SavedBytes(root):
    """Capture the exact portable owner files, excluding the external source selection."""

    return {path.relative_to(root): path.read_bytes() for path in root.rglob("*") if path.is_file()}


def test_InstalledRolloutReviewReadsRelocatedAcknowledgedOriginal(tmp_path):
    """Capture the original and review exact workload facts without changing prior owners."""

    context = ConsoleContext(tmp_path, profile=_PROFILE)
    root, _, cluster, evidence, externalSource = context
    original = _ROLLOUT_FIXTURE.read_bytes()
    externalSource.write_bytes(original)
    status, imported = Import(tmp_path, context, profile=_PROFILE)
    assert status == 0 and all(imported[key] == "confirmed" for key in (
        "acquisition_commit", "model_commit", "workspace_commit",
    )), f"The source must be acknowledged by all three owners: {imported}"
    record = evidence.Get(imported["evidence_id"])
    assert evidence.Read(record.reference) == original, "Exact original bytes must be retained"
    model = LocalModelStore(root).Open()
    workspace = LocalWorkspaceStore(root).Open()
    snapshot = ReportSnapshot(model).SnapshotDigest()
    normalized = CanonicalModelJson(model.ToDict())
    assert not any(key in normalized for key in (
        b"reported_ready_replicas", b"metadata_generation", b"configured_replicas",
    )), "Additive review fields must stay outside v1 normalization"
    before = SavedBytes(root)
    moved = tmp_path / "Moved Rollout Workspace"
    root.rename(moved)
    externalSource.unlink()
    movedEvidence = RuntimeEvidenceStore(moved / "evidence", profile=_PROFILE)
    movedContext = (moved, model, cluster, movedEvidence, externalSource)
    status, replay = Import(tmp_path, movedContext, evidence_id=record.evidence_id,
                            profile=_PROFILE)
    assert status == 0 and replay["created"] == replay["updated"] == 0, (
        "The existing retained import must remain a no-op after relocation"
    )

    arguments = ["runtime", _ACTION, str(moved), "--evidence", record.evidence_id, "--json"]
    status, reviewed = Console(tmp_path, arguments)
    assert status == 0 and reviewed["status"] == "succeeded", f"Review failed: {reviewed}"
    view = reviewed["inventory"]
    facts = {item.Reference(): item for item in model.observations}
    source = facts[view["list_source_observation_reference"]]
    assert view["list_cluster_reference"] == cluster.Reference() == source.subject_reference, (
        "The report must reference the owning cluster"
    )
    assert source.attributes["evidence_id"] == view["list_record_reference"] and (
        view["list_record_reference"] == record.evidence_id
    ), "The report must reference the acknowledged acquisition"
    assert view["list_source_sha256"] == hashlib.sha256(original).hexdigest(), (
        "The view must identify the exact retained original bytes"
    )
    assert view["workspace_revision"] == workspace.revision and (
        view["model_revision"] == model.revision and view["snapshot_sha256"] == snapshot
    ), "The report must pin both saved owner revisions and the model digest"
    rows = view["workloads"]
    assert view["workload_count"] == len(rows) == 3, "Only Deployment and StatefulSet are selected"
    assert [(row["resource_kind"], row["namespace"], row["name"],
             tuple(row[key] for key in _ROLLOUT_FIELDS)) for row in rows] == [
        ("Deployment", "blue", "review", (0, 8, 7, 4, 3, 2, 1, None, 3)),
        ("StatefulSet", "blue", "review", (6, 17, 17, 6, 2, 0, None, 4, None)),
        ("Deployment", "green", "review", (None,) * len(_ROLLOUT_FIELDS)),
    ], "Exact configured, source-reported and unknown values must remain separate in UID order"

    for row in rows:
        resource = row["resource_reference"]
        fact = facts[row["original_observation_reference"]]
        assert resource in workspace.object_references and resource == fact.subject_reference, (
            "The row must identify an exact owned original resource"
        )
        assert row["resource_uid"] == fact.attributes["resource_uid"], (
            "Same names across kinds and namespaces must retain their own UID"
        )
        assert fact.provenance == source.provenance, "Each row must bind the exact source import"

    assert all(view[key] is None for key in (
        "effective_rollout", "status_freshness", "physical_reachability",
    )), "Even equal generations give no live rollout or readiness conclusion"
    assert "SYNTHETIC_" not in json.dumps(reviewed), "Unselected fields leaked into the review"
    assert before == SavedBytes(moved), "Read and replay must preserve all portable owner bytes"


def test_InstalledRolloutRefusalPreservesImportCompatibility(tmp_path):
    """A previously ignored malformed status refuses only the opt-in review."""

    context = ConsoleContext(tmp_path, profile=_PROFILE)
    root, _, _, _, source = context
    malformed = json.loads(_ROLLOUT_FIXTURE.read_bytes())
    malformed["items"][2]["status"]["readyReplicas"] = "SYNTHETIC_MALFORMED_REPLICA_COUNT"
    source.write_bytes(CanonicalModelJson(malformed))
    status, imported = Import(tmp_path, context, profile=_PROFILE)
    assert status == 0 and imported["workspace_commit"] == "confirmed", (
        "Import v1 must still admit its previously ignored fields"
    )
    selected = imported["evidence_id"]
    before = SavedBytes(root)

    for reference, code, failure in (
        (selected, 4, "integrity"), ("sha256:" + "f" * 64, 4, "integrity"),
        ("SYNTHETIC_INVALID_SELECTION", 2, "configuration"),
    ):
        status, review = Console(tmp_path, ["runtime", _ACTION, str(root), "--evidence", reference,
                                         "--json"])
        assert status == code and review == {"schema_version": 1, "command": _COMMAND,
            "status": "failed", "inventory": None, "failure": failure}, (
            "A refused review must emit a fixed diagnostic without revealing source values"
        )

    source.unlink()
    status, replay = Import(tmp_path, context, evidence_id=selected, profile=_PROFILE)
    assert status == 0 and replay["created"] == replay["updated"] == 0, (
        "Opt-in refusal must preserve replay for the exact old original"
    )
    assert before == SavedBytes(root), "Failed review and exact replay must preserve every owner"
