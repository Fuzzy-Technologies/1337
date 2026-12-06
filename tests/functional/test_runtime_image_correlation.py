# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Replay genuine observations of one owned image through the installed product and SDK."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fuzzy1337.docker_runtime_view import ViewRetainedDockerImageUse
from fuzzy1337.evidence import EvidenceProvenance, LocalEvidenceStore
from fuzzy1337.images import ImageIdentity
from fuzzy1337.kubernetes_runtime_view import ViewRetainedKubernetesImageUse
from fuzzy1337.model import (
    LocalModelStore,
    ModelProvenance,
    ObjectIdentity,
    ObjectKind,
    SecurityObject,
)
from fuzzy1337.native_image_completion import VerifyNativeImageScanCompletion
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.e2e.test_runtime_cli import Console, Import

_ORACLE = json.loads((Path(__file__).parents[1] / "fixtures" / "trivy" /
                      "runtime_image_oracle.json").read_bytes())
_CONFIG = _ORACLE["config"]
_DIGEST = _ORACLE["manifest"]
_IMAGE = _ORACLE["repository"] + "@" + _DIGEST
_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"


@pytest.fixture(name="physicalImage")
def PhysicalImage(request):
    """Require the admitted native workspace and originals from the explicitly chosen fixture."""

    source = os.environ.get("FUZZY1337_RUNTIME_IMAGE_SOURCE")

    if source is None:
        pytest.skip("Select original local runtime evidence to run physical image acceptance")

    directory = Path(source).resolve(strict=True)
    parent = request.getfixturevalue("tmp_path")
    root = parent / "reopened"
    shutil.copytree(directory / "workspace", root)
    native = json.loads((directory / "native-summary.json").read_bytes())
    receipt = native["completion_record_reference"]
    assert native["state"] == "completed" and receipt, "Native completion must have succeeded"
    verified = VerifyNativeImageScanCompletion(root, receipt)
    assert verified.image == ImageIdentity(_CONFIG, "config"), "Original scan config changed"
    report = json.loads(verified.report_stdout)
    packages = [{"name": package["Name"], "version": package["Version"],
                 "source_licenses": package.get("Licenses")} for result in report["Results"]
                for package in result.get("Packages", [])]
    assert packages == _ORACLE["packages"], "The scanned package or declared license changed"
    assert verified.archive_input.sha256 == _ORACLE["docker_archive_sha256"], (
        "The native completion must identify the original fixture archive"
    )
    status, detail = Console(parent, ["scope", "create", str(root), "--id", "owned",
        "--allow-ip", "192.0.2.1", "--json"])
    assert status == 0, f"Could not register the owned runtime scope: {detail}"

    return root, directory, receipt


def RuntimeAnchor(root, kind, key, attributes):
    """Register a local anchor for the archived operator-owned runtime evidence."""

    model = LocalModelStore(root)
    state = model.Open()
    provenance = ModelProvenance("synthetic.runtime", "run:local-runtime",
        datetime.now(UTC).isoformat(), "scope:owned", "fixture:owned-sbom")
    anchor = SecurityObject(ObjectIdentity(state.workspace_id, kind, key),
                            attributes, (provenance,))
    updated, _ = state.Apply(objects=(anchor,))
    model.Save(updated, expected_revision=state.revision)

    return anchor


def test_LocalKubernetesContainerAndManifestCorrelation(physicalImage, tmp_path):
    """Check both Pods against original API bytes, CRI identity and an admitted native scan."""

    root, directory, receipt = physicalImage
    manifest = (directory / "manifest.json").read_bytes()
    assert "sha256:" + hashlib.sha256(manifest).hexdigest() == _DIGEST, "Manifest digest changed"
    assert json.loads(manifest)["config"]["digest"] == _CONFIG, "Manifest config changed"
    cluster = RuntimeAnchor(root, ObjectKind.ASSET, "kubernetes-cluster:owned-cluster",
                            {"asset_type": "kubernetes-cluster", "cluster_id": "owned-cluster"})
    ws = LocalWorkspaceStore(root)
    state = ws.Open()
    evidence = LocalEvidenceStore(root / "evidence")
    timestamp = datetime.now(UTC).isoformat()
    scope = VerifyNativeImageScanCompletion(root, receipt).native.provenance.scope_reference
    origin = EvidenceProvenance(state.workspace_id, scope, "image.oci-manifest", "1",
                                None, timestamp, timestamp)
    proof = evidence.Put(manifest, "oci-image-manifest", _MEDIA_TYPE, origin)
    ws.Save(replace(state, evidence_references=(*state.evidence_references, proof.reference),
        evidence_record_references=(*state.evidence_record_references, proof.evidence_id)))
    source = directory / "pods.json"
    status, summary = Import(tmp_path, (root, None, cluster, evidence, source),
                             profile="kubernetes-list")
    assert status == 0, f"Installed console failed to import original Pod List: {summary}"
    documents = {pod["metadata"]["name"]: pod for pod in json.loads(source.read_bytes())["items"]}
    assert set(documents) == set(_ORACLE["kubernetes_runtime_use"]), "Both owned Pods are required"
    containers = {key: value["status"]["containerStatuses"][0] for key, value in documents.items()}
    oracle = json.loads((directory / "cri.json").read_bytes())
    assert oracle["state"] == "CONTAINER_RUNNING" and oracle["imageRef"] in (_IMAGE, _DIGEST), (
        "Independent container runtime must report the selected manifest"
    )
    assert containers["sbom-running"]["containerID"] == "containerd://" + oracle["id"], (
        "API Pod must report the independently inspected running container"
    )
    assert containers["sbom-running"]["state"].get("running") and (
        "waiting" in containers["sbom-waiting"]["state"]
    ), "Original Pod statuses must establish separate positive and negative controls"

    view = ViewRetainedKubernetesImageUse(root, summary["evidence_id"], receipt, _IMAGE,
                                         proof.evidence_id)
    rows = {row["resource_uid"]: row for row in view["containers"]}
    assert len(rows) == 2 and view["running_image"] == _CONFIG, "Unexpected Pod image selection"

    for name, pod in documents.items():
        expected = {"manifest_digest": _DIGEST, "config_digest": _CONFIG} if (
            _ORACLE["kubernetes_runtime_use"][name]) else None
        row = rows[pod["metadata"]["uid"]]
        assert row["container_name"] == "sample" and row["reported_runtime_use"] == expected, (
            "Product attribution must match the runtime state of each uniquely identified Pod"
        )

    assert view["list_source_sha256"] == hashlib.sha256(source.read_bytes()).hexdigest(), (
        "Readback must use the exact original API List"
    )


def test_LocalDockerContainerAndNativeConfigCorrelation(physicalImage, tmp_path):
    """Prove the two saved states of the same container against Docker and the native receipt."""

    root, directory, receipt = physicalImage
    host = RuntimeAnchor(root, ObjectKind.HOST, "192.0.2.1", {"fixture_kind": "owned-local-host"})
    evidence = LocalEvidenceStore(root / "evidence")
    oracle = json.loads((directory / "docker-oracle.json").read_bytes())
    assert oracle["config"] == _CONFIG and (
        oracle["docker_ps_filter_matches"] == _ORACLE["docker_states"]
    ), "Independent Docker state filters must match the same local container"
    image = ImageIdentity(_CONFIG, "config")
    records = {}

    for name in _ORACLE["docker_states"]:
        source = directory / f"docker-{name}.json"
        data = json.loads(source.read_bytes())
        assert len(data) == 1 and data[0]["Id"] == oracle["container_id"] and (
            data[0]["Image"] == _CONFIG
        ), "Each original inspect must identify the same container and scanned config"
        code, result = Import(tmp_path, (root, None, host, evidence, source))
        assert code == 0, f"Installed console failed to import original Docker inspect: {result}"
        records[name] = (result["evidence_id"], hashlib.sha256(source.read_bytes()).hexdigest())

    for name, (record, digest) in records.items():
        view = ViewRetainedDockerImageUse(root, record, receipt, image)
        assert view["inspect_source_sha256"] == digest and view["image_config_id"] == _CONFIG, (
            "Readback must retain the selected original and the independently scanned config"
        )
        row, = view["containers"]
        assert row["reported_status"] == name and row["reported_running"] is (name == "running"), (
            "Each historic occurrence must retain its observed state after both imports"
        )
