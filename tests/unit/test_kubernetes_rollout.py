# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verification and compatibility regressions for the retained Kubernetes rollout view."""

from __future__ import annotations

import json
import socket
import subprocess
from dataclasses import replace

import pytest

from fuzzy1337 import kubernetes_runtime_view as viewModule
from fuzzy1337.evidence import EvidenceError, LocalEvidenceStore
from fuzzy1337.model import CanonicalModelJson, LocalModelStore
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.docker_helpers import FIXTURES
from tests.runtime_helpers import Arguments, KubernetesContext, Run

_PROFILE = "kubernetes-list"
_ROLLOUT_FIXTURE = FIXTURES / "kubernetes-rollout.owned.v1.json"


def ImportList(context, payload):
    """Use the real v1 import handler and return the acknowledged source manifest ID."""

    context[4].write_bytes(CanonicalModelJson(payload))
    status, imported = Run(Arguments(context, profile=_PROFILE))
    assert status == 0 and imported["workspace_commit"] == "confirmed", (
        f"The v1 importer no longer accepts the original: {imported}"
    )

    return imported["evidence_id"]


@pytest.fixture(name="rolloutContext")
def RolloutContext(request):
    """Seed one saved workspace with all independent source and model owners."""

    context = KubernetesContext(request.getfixturevalue("tmp_path"))
    manifest = ImportList(context, json.loads(_ROLLOUT_FIXTURE.read_bytes()))

    return context, manifest


@pytest.mark.parametrize(("section", "field", "value"), [
    ("spec", "replicas", True), ("spec", "replicas", -1), ("spec", "replicas", 1 << 31),
    ("status", "replicas", 1.0), ("status", "readyReplicas", "2"),
    ("status", "availableReplicas", {}), ("status", "unavailableReplicas", []),
    ("metadata", "generation", False), ("metadata", "generation", -1),
    ("status", "observedGeneration", 1 << 63),
])
def test_RolloutInvalidNumbersRefuseReviewOnly(tmp_path, section, field, value):
    """Previously ignored v1 fields become strict only in the explicitly selected view."""

    context = KubernetesContext(tmp_path)
    payload = json.loads(_ROLLOUT_FIXTURE.read_bytes())
    payload["items"][2][section][field] = value
    manifest = ImportList(context, payload)

    with pytest.raises(ValueError, match="requires a bounded nonnegative integer"):
        viewModule.ViewRetainedKubernetesRollout(context[0], manifest)


def test_RolloutBoundariesRetainExactOriginalIntegers(tmp_path):
    """Inclusive int32 and int64 limits retain exact values and imply no live state."""

    context = KubernetesContext(tmp_path)
    payload = json.loads(_ROLLOUT_FIXTURE.read_bytes())
    deployment = payload["items"][2]
    deployment["spec"]["replicas"] = deployment["status"]["replicas"] = (1 << 31) - 1
    deployment["metadata"]["generation"] = deployment["status"]["observedGeneration"] = (
        (1 << 63) - 1
    )
    manifest = ImportList(context, payload)
    view = viewModule.ViewRetainedKubernetesRollout(context[0], manifest)
    row = view["workloads"][0]
    assert row["configured_replicas"] == row["reported_replicas"] == (1 << 31) - 1, (
        "Valid int32 counts must retain their original precision"
    )
    assert row["metadata_generation"] == row["reported_observed_generation"] == (1 << 63) - 1, (
        "Valid int64 generations must retain their original precision"
    )
    assert view["effective_rollout"] is None and view["status_freshness"] is None, (
        "Matching numbers must not imply a fresh or completed rollout"
    )


def test_RolloutRejectsNonObjectSelectedStatus(tmp_path):
    """Strictly validate the chosen status object without invalidating old evidence."""

    context = KubernetesContext(tmp_path)
    payload = json.loads(_ROLLOUT_FIXTURE.read_bytes())
    payload["items"][2]["status"] = [1]
    manifest = ImportList(context, payload)

    with pytest.raises(ValueError, match="selected section requires an object"):
        viewModule.ViewRetainedKubernetesRollout(context[0], manifest)


def test_RolloutWithoutSelectedWorkloadsReturnsEmptyRows(tmp_path):
    """No captured Deployment or StatefulSet yields zero rows and unknown live facts."""

    context = KubernetesContext(tmp_path)
    payload = json.loads(_ROLLOUT_FIXTURE.read_bytes())
    payload["items"] = [payload["items"][1]]
    manifest = ImportList(context, payload)
    view = viewModule.ViewRetainedKubernetesRollout(context[0], manifest)
    assert view["workload_count"] == 0 and view["workloads"] == [], (
        "Other kinds' status must not enter the selected workload view"
    )
    assert view["physical_reachability"] is None, "Empty rows prove no physical outcome"


@pytest.mark.parametrize(("changed", "failure"), [
    ("workspace", "lacks exact saved workload membership"),
    ("namespace", "lacks exact saved workload membership"),
    ("provenance", "lacks exact saved workload membership"),
    ("fact", "lacks its original saved observation"),
    ("source", "requires one saved source observation"),
])
def test_RolloutVerifiesExactCurrentMembershipAndOriginalFact(rolloutContext, changed, failure):
    """Refuse the review when source-attribution or current owner membership is incomplete."""

    context, manifest = rolloutContext
    root = context[0]
    store = LocalModelStore(root)
    model = store.Open()
    workload = next(item for item in model.objects if item.attributes.get("resource_kind") == (
        "Deployment") and item.attributes["namespace"] == "blue")
    reference = workload.Reference()

    if changed == "workspace":
        workspaceStore = LocalWorkspaceStore(root)
        workspace = workspaceStore.Open()
        workspaceStore.Save(replace(workspace, object_references=tuple(
            item for item in workspace.object_references if item != reference)))

    elif changed in {"namespace", "provenance"}:
        if changed == "namespace":
            modified = replace(workload, attributes={**workload.attributes, "namespace": "green"})

        else:
            provenance = replace(workload.provenance[0], run_reference="run:unrelated")
            modified = replace(workload, provenance=(provenance,))

        objects = tuple(modified if item == workload else item for item in model.objects)
        store.Save(replace(model, revision=model.revision + 1, objects=objects),
                   expected_revision=model.revision)

    else:
        kind = "runtime-import-source" if changed == "source" else "kubernetes-list-fact"
        subject = context[2].Reference() if changed == "source" else reference
        observations = tuple(item for item in model.observations
                             if (item.kind, item.subject_reference) != (kind, subject))
        store.Save(replace(model, revision=model.revision + 1, observations=observations),
                   expected_revision=model.revision)

    with pytest.raises(ValueError, match=failure):
        viewModule.ViewRetainedKubernetesRollout(root, manifest)


def test_RolloutReadsOnlyRetainedData(rolloutContext, monkeypatch):
    """The SDK review must not start a process, acquire evidence or update a saved owner."""

    context, manifest = rolloutContext
    context[4].unlink()

    def Refuse(*args, **kwargs):
        """Reject attempts to acquire or write data during the read-only projection."""

        pytest.fail("The rollout review attempted a process, network access or owner write")

    monkeypatch.setattr(socket, "socket", Refuse)
    monkeypatch.setattr(socket, "create_connection", Refuse)
    monkeypatch.setattr(subprocess, "Popen", Refuse)
    monkeypatch.setattr(LocalWorkspaceStore, "Save", Refuse)
    monkeypatch.setattr(LocalModelStore, "Save", Refuse)
    monkeypatch.setattr(LocalEvidenceStore, "Put", Refuse)
    view = viewModule.ViewRetainedKubernetesRollout(context[0], manifest)
    assert view["workload_count"] == 3, "A read-only review must use its retained source"


def test_RolloutRefusesCorruptOriginalAndOversizedResult(rolloutContext, monkeypatch):
    """Fail closed if the source hash or output budget disagrees."""

    context, manifest = rolloutContext
    root, _, _, evidence, _ = context

    with monkeypatch.context() as guard:
        guard.setattr(viewModule, "_MAX_ROLLOUT_RESULT_BYTES", 1)

        with pytest.raises(ValueError, match="exceeds its bounded result size"):
            viewModule.ViewRetainedKubernetesRollout(root, manifest)

    record = evidence.Get(manifest)
    rawPath = root / "evidence" / record.reference.locator
    original = rawPath.read_bytes()
    rawPath.write_bytes(original.replace(b"SYNTHETIC_", b"CORRUPTED_"))

    with pytest.raises(EvidenceError, match="digest or length"):
        viewModule.ViewRetainedKubernetesRollout(root, manifest)

    rawPath.write_bytes(original + b" ")

    with pytest.raises(ValueError, match="source differs from original custody"):
        viewModule.ViewRetainedKubernetesRollout(root, manifest)


def test_RolloutRefusesAnObservedModelChange(rolloutContext, monkeypatch):
    """Reopen the saved model after interpretation to detect a competing owner's advance."""

    context, manifest = rolloutContext
    root = context[0]
    match = viewModule.MatchRolloutWorkloads

    def MatchAndAdvance(batch, workspace, model):
        """Advance the persisted model after the original membership checks succeed."""

        rows = match(batch, workspace, model)
        LocalModelStore(root).Save(replace(model, revision=model.revision + 1),
                                   expected_revision=model.revision)

        return rows

    monkeypatch.setattr(viewModule, "MatchRolloutWorkloads", MatchAndAdvance)

    with pytest.raises(ValueError, match="saved basis changed"):
        viewModule.ViewRetainedKubernetesRollout(root, manifest)


def test_RolloutCommandMapsInterruptionToFixedDiagnostics(rolloutContext, monkeypatch):
    """An interrupted verification exits 130 without claiming a successful projection."""

    context, manifest = rolloutContext

    def Interrupt(*args):
        """Interrupt the view after parsing and before a result becomes available."""

        raise KeyboardInterrupt

    monkeypatch.setattr(viewModule, "ViewRetainedKubernetesRollout", Interrupt)
    status, outcome = Run(["review-kubernetes-rollout", str(context[0]), "--evidence", manifest])
    assert status == 130 and outcome["inventory"] is None and outcome["failure"] == "interrupted", (
        "An interrupted command must return only the fixed incomplete outcome"
    )
