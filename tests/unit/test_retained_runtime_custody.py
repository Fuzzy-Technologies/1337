# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Check manifest stability while saved runtime data is projected."""

from __future__ import annotations

from dataclasses import replace

import pytest

from fuzzy1337 import docker_runtime_view, kubernetes_runtime_view
from fuzzy1337.evidence import LocalEvidenceStore
from tests.docker_helpers import FIXTURES
from tests.runtime_helpers import Arguments, Context, KubernetesContext, Run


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
