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


@pytest.fixture(name="runtimeDirectory")
def RuntimeDirectory():
    """Use only the explicitly selected evidence directory from a local owned session."""

    source = os.environ.get("FUZZY1337_RUNTIME_IMAGE_SOURCE")

    if source is None:
        pytest.skip("Select original local runtime evidence to run physical image acceptance")

    return Path(source).resolve(strict=True)


@pytest.fixture(name="physicalImage")
def PhysicalImage(request, runtimeDirectory):
    """Require the admitted native workspace and originals from the explicitly chosen fixture."""

    directory = runtimeDirectory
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


def KubernetesObservations(directory):
    """Verify recorded Pod-to-CRI identities and the named-resource authorization."""

    source = directory / "pods.json"
    documents = {pod["metadata"]["name"]: pod for pod in json.loads(source.read_bytes())["items"]}
    assert set(documents) == set(_ORACLE["kubernetes_runtime_use"]), "Both owned Pods are required"
    containers = {key: value["status"]["containerStatuses"][0] for key, value in documents.items()}
    oracle = json.loads((directory / "cri.json").read_bytes())
    raw = (directory / "cri-original.json").read_bytes()
    original = json.loads(raw)["status"]
    assert hashlib.sha256(raw).hexdigest() == oracle["sha256"] and all(
        oracle[key] == original[key] for key in ("id", "state", "imageRef")
    ), "The independent selected fields must match the exact original CRI response"
    reader = json.loads((directory / "reader.json").read_bytes())
    assert reader == {"principal": "system:serviceaccount:owned-sbom:observation-reader",
        "names": ["sbom-running", "sbom-waiting"], "verbs": ["get"], "namespace": "owned-sbom"}, (
        "The Kubernetes reader must only select the two named case resources"
    )
    assert oracle["state"] == "CONTAINER_RUNNING" and oracle["imageRef"] in (_IMAGE, _DIGEST), (
        "Independent container runtime must report the selected manifest"
    )
    assert containers["sbom-running"]["containerID"] == "containerd://" + oracle["id"], (
        "API Pod must report the independently inspected running container"
    )
    assert containers["sbom-running"]["state"].get("running") and (
        "waiting" in containers["sbom-waiting"]["state"]
    ), "Original Pod statuses must establish separate positive and negative controls"

    return documents


def test_LocalNamedPodObservations(runtimeDirectory, tmp_path):
    """Import the two actual API responses and independently check the observed container state."""

    from tests.runtime_helpers import KubernetesContext

    documents = KubernetesObservations(runtimeDirectory)
    root, _, anchor, evidence, _ = KubernetesContext(tmp_path)
    source = runtimeDirectory / "pods.json"
    code, summary = Import(tmp_path, (root, None, anchor, evidence, source),
                           profile="kubernetes-list")
    assert code == 0 and summary["workspace_commit"] == "confirmed", summary
    original = evidence.Get(summary["evidence_id"])
    assert evidence.Read(original.reference) == source.read_bytes(), "Original Pod List changed"
    model = LocalModelStore(root).Open()
    found = {item.attributes["resource_uid"] for item in model.objects
             if item.attributes.get("resource_kind") == "Pod"}
    assert found == {pod["metadata"]["uid"] for pod in documents.values()}, (
        "The canonical model must contain both original Pod identities"
    )


def test_LocalDockerCollectorReopensOriginals(runtimeDirectory):
    """Verify each acknowledged capture and each runtime fact against independent Docker inspect."""

    directory = runtimeDirectory
    root = directory / "docker-workspace"
    ws = LocalWorkspaceStore(root).Open()
    evidence = LocalEvidenceStore(root / "evidence")
    identities = set()

    for name in _ORACLE["docker_states"]:
        summary = json.loads((directory / f"docker-product-{name}.json").read_bytes())
        assert summary["status"] == "succeeded" and (
            summary["capture_workspace_commit"] == "confirmed"
        ), "Owned provider did not acknowledge a completed acquisition"
        capture = evidence.Get(summary["receipt"])
        record = evidence.Get(summary["inventory_manifest"])
        assert {capture.evidence_id, record.evidence_id} <= set(ws.evidence_record_references), (
            "Both capture and privacy-scoped inventory must be acknowledged by their actual owner"
        )
        metadata = json.loads(evidence.Read(capture.reference))
        raw = evidence.Read(record.reference)
        assert metadata["inventory_manifest"] == record.evidence_id and (
            raw == (directory / f"docker-provider-{name}.json").read_bytes()
        ), "Acquisition and readback must name the same original projected bytes"
        item, = json.loads(raw)
        independent, = json.loads((directory / f"docker-provider-oracle-{name}.json").read_bytes())
        assert all(item[key] == independent[key] for key in ("Id", "Image")), (
            "The live collector must select the exact independently inspected local container"
        )
        assert item["Image"] == _CONFIG and item["State"]["Status"] == name and (
            item["State"]["Running"] == independent["State"]["Running"] == (name == "running")
        ), "Both sources must agree with the known image and each state transition"
        identities.add(item["Id"])

    assert len(identities) == 1, "The same owned container must transition between both states"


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
    documents = KubernetesObservations(directory)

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
