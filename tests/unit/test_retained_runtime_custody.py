# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Check manifest stability while saved runtime data is projected."""

from __future__ import annotations

from dataclasses import replace

import pytest

from fuzzy1337 import docker_runtime_view, kubernetes_runtime_view
from fuzzy1337.evidence import EvidenceError, LocalEvidenceStore
from fuzzy1337.native_image_completion import VerifyNativeImageScanCompletion
from tests.docker_helpers import FIXTURES
from tests.runtime_helpers import Arguments, Context, KubernetesContext, Run
from tests.unit.test_kubernetes_runtime_view import KubernetesImageUse as KubernetesImageUse
from tests.unit.test_native_image_policy import authority as authority
from tests.unit.test_native_image_policy import collector as collector
from tests.unit.test_native_image_policy import material_control as material_control
from tests.unit.test_native_image_policy import observation_runner as observation_runner
from tests.unit.test_native_image_policy import simulated_observer as simulated_observer
from tests.unit.test_native_image_workflow import DockerImageUse as DockerImageUse


@pytest.mark.parametrize(("review", "profile", "viewModule", "projectionName"), [
    pytest.param("review-docker-lifecycle", "docker-inspect", docker_runtime_view,
                 "RetainedContainerRows", id="docker-lifecycle"),
    pytest.param("review-docker-isolation", "docker-inspect", docker_runtime_view,
                 "RetainedContainerRows", id="docker-isolation"),
    pytest.param("review-kubernetes-rollout", "kubernetes-list", kubernetes_runtime_view,
                 "MatchRolloutWorkloads", id="kubernetes-rollout"),
])
@pytest.mark.parametrize("change", ["remove", "replace"])
def test_RetainedRuntimeReviewRefusesManifestChangesDuringProjection(
    tmp_path, monkeypatch, review, profile, viewModule, projectionName, change,
):
    """Reject an unstable acquisition while preserving the original raw bytes and other owners."""

    if profile == "kubernetes-list":
        context = KubernetesContext(tmp_path)
        context[4].write_bytes((FIXTURES / "kubernetes-rollout.owned.v1.json").read_bytes())

    else:
        context = Context(tmp_path)

    root, _, _, evidence, _ = context
    status, imported = Run(Arguments(context, profile=profile))
    assert status == 0 and imported["workspace_commit"] == "confirmed", (
        "The original source must be acknowledged before the review"
    )
    manifest = imported["evidence_id"]
    record = evidence.Get(manifest)
    manifestPath = evidence.StoragePath(("records", f"{manifest[7:]}.json"))
    owners = (root / "workspace.json", root / "state" / "model" / "model.json",
              root / "evidence" / record.reference.locator)
    ownerBytes = {path: path.read_bytes() for path in owners}
    project = getattr(viewModule, projectionName)
    originalRead = LocalEvidenceStore.Read
    rawReads = []

    def ReadAndCount(store, reference):
        """Track the original raw read without altering its saved contents."""

        rawReads.append(reference)

        return originalRead(store, reference)

    def ProjectAndChangeManifest(*args, **kwargs):
        """Change only the selected acquisition after deriving the verified rows."""

        rows = project(*args, **kwargs)

        if change == "remove":
            manifestPath.unlink()

        else:
            provenance = replace(record.provenance, tool_version="synthetic-alternate-source")
            manifestPath.write_bytes(replace(record, provenance=provenance).Serialize())

        return rows

    monkeypatch.setattr(LocalEvidenceStore, "Read", ReadAndCount)
    monkeypatch.setattr(viewModule, projectionName, ProjectAndChangeManifest)
    status, outcome = Run([review, str(root), "--evidence", manifest])

    assert status == 4 and outcome == {
        "schema_version": 1,
        "command": "runtime." + review,
        "status": "failed",
        "inventory": None,
        "failure": "integrity",
    }, "Changes to the selected manifest must suppress the entire result"
    assert rawReads == [record.reference], "The final check must not reread the raw original"
    assert all(path.read_bytes() == contents for path, contents in ownerBytes.items()), (
        "This test changes only the selected manifest"
    )


@pytest.mark.parametrize(("fixtureName", "viewModule", "viewName", "projectionName"), [
    pytest.param("dockerImageUse", docker_runtime_view, "ViewRetainedDockerImageUse",
                 "RetainedContainerOccurrences", id="docker-image-use"),
    pytest.param("kubeImageUse", kubernetes_runtime_view, "ViewRetainedKubernetesImageUse",
                 "MatchDeclarations", id="kubernetes-image-use"),
])
@pytest.mark.parametrize("role", ["runtime", "completion", "operation"])
@pytest.mark.parametrize("change", ["remove", "replace"])
def test_RetainedRuntimeImageUseRefusesManifestChangesDuringProjection(
    request, monkeypatch, fixtureName, viewModule, viewName, projectionName, role, change,
):
    """Revalidate the selected manifest and contributing receipts after the rows are derived."""

    selected = request.getfixturevalue(fixtureName)
    root = selected.root
    store = LocalEvidenceStore(root / "evidence")
    scan = VerifyNativeImageScanCompletion(root, selected.receipt)
    identities = {
        "runtime": selected.record.evidence_id,
        "completion": selected.receipt,
        "operation": scan.native.records[-1].evidence_id,
    }
    manifest = store.ReadManifest(identities[role])
    manifestPath = store.StoragePath(("records", f"{manifest.evidence_id[7:]}.json"))
    owners = (root / "workspace.json", root / "state" / "model" / "model.json",
              root / "evidence" / selected.record.reference.locator)
    ownerBytes = {path: path.read_bytes() for path in owners}
    project = getattr(viewModule, projectionName)
    review = getattr(viewModule, viewName)
    image = selected.image if fixtureName == "dockerImageUse" else (
        selected.payload["items"][0]["spec"]["containers"][0]["image"])
    arguments = (root, selected.record.evidence_id, selected.receipt, image)
    originalRead = LocalEvidenceStore.Read
    rawReads = []

    def ReadAndCount(evidence, reference):
        """Track all raw reads through the original bounded owner."""

        rawReads.append(reference)

        return originalRead(evidence, reference)

    def ProjectAndChangeManifest(*args, **kwargs):
        """Keep all raw data in place and change one verified manifest before return."""

        rows = project(*args, **kwargs)

        if change == "remove":
            manifestPath.unlink()

        else:
            provenance = replace(manifest.provenance, tool_version="synthetic-alternate-source")
            manifestPath.write_bytes(replace(manifest, provenance=provenance).Serialize())

        return rows

    monkeypatch.setattr(LocalEvidenceStore, "Read", ReadAndCount)
    assert review(*arguments)["containers"], "The intact retained evidence must yield rows"
    expectedReads = tuple(rawReads)
    assert expectedReads.count(selected.record.reference) == 1, (
        "The selected runtime original must be read exactly once"
    )
    rawReads.clear()
    monkeypatch.setattr(viewModule, projectionName, ProjectAndChangeManifest)
    failure = "evidence manifest is missing" if change == "remove" else (
        "manifest digest does not match the evidence identity")

    with pytest.raises(EvidenceError, match=failure):
        review(*arguments)

    assert tuple(rawReads) == expectedReads, "Receipt rechecks must not reread any raw blobs"
    assert all(path.read_bytes() == contents for path, contents in ownerBytes.items()), (
        "The competing change must affect only the selected manifest"
    )
