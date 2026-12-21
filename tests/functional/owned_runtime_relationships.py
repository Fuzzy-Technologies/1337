# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify a local K3s fixture against installed inventory, the model and a relocated report."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sysconfig
import tempfile
from pathlib import Path

import fuzzy1337
from fuzzy1337.model import LocalModelStore
from fuzzy1337.scope import (
    AuthorizationState,
    LocalScopeStore,
    ScopeAuthorization,
    ScopeSnapshot,
    Target,
    TargetKind,
)
from tests.e2e.test_runtime_cli import Console, ConsoleContext, Import
from tests.functional.owned_relationship_fixture import Prepare

_NAMESPACE = "owned-relationships"
_ORIGIN = "https://127.0.0.1:6443"


def RuntimeState(pod, oracle, phase):
    """Compare a kubelet container ID with the separate CRI inspection of that container."""

    status = pod["status"]
    assert status["phase"] == phase, "The original Pod reported an unexpected phase"
    entries = status.get("containerStatuses", [])

    if phase == "Pending":
        assert not any(item.get("containerID") or item.get("imageID") for item in entries), (
            "The unscheduled Pod unexpectedly reported a container or image identity"
        )

        return {"reported_phase": phase, "reported_container": None}

    selected, = entries
    state = oracle["status"]
    reference = "containerd://" + state["id"]
    assert re.fullmatch(r"[a-f0-9]{64}", state["id"]), "The CRI must identify a single container"
    assert selected["containerID"] == reference and state["state"] == "CONTAINER_RUNNING", (
        "The kubelet and the CRI did not confirm the same running container"
    )
    assert selected["state"].get("running") and selected["ready"], "The container is not ready"
    assert selected["imageID"] and selected["name"] == state["metadata"]["name"] == "idle", (
        "The CRI record belongs to a different workload container"
    )

    return {"reported_phase": phase, "cri_state": state["state"],
            "container_id_sha256": hashlib.sha256(state["id"].encode()).hexdigest()}


def VerifyCase(directory, parent, phase, oracle):
    """Use one real Deployment/Pod export and compare all accepted ownership edges."""

    raw = (directory / (phase.lower() + ".json")).read_bytes()
    original = json.loads(raw)
    resources = original["items"]
    pod = next(item for item in resources if item["kind"] == "Pod")
    runtime = RuntimeState(pod, oracle, phase)
    expected = {"Deployment": "owned-template", "Pod": "owned-" + phase.lower()}
    assert len(resources) == 2 and {item["kind"]: item["metadata"]["name"] for item in
                                    resources} == expected, "The selected fixture export changed"
    context = ConsoleContext(parent, profile="kubernetes-list")
    workspace, _, cluster, _, source = context
    source.write_bytes(raw)
    status, summary = Import(parent, context, profile="kubernetes-list")
    assert status == 0 and all(summary[name + "_commit"] == "confirmed" for name in
                               ("acquisition", "model", "workspace")), "Incomplete original import"
    digest = hashlib.sha256(raw).hexdigest()
    prefix = "/namespaces/" + _NAMESPACE
    routes = {"Deployment": "/apis/apps/v1" + prefix + "/deployments/", "Pod": "/api/v1" + prefix
              + "/pods/"}
    targets = (Target(TargetKind.IP, "127.0.0.1"), *(Target(TargetKind.URL, _ORIGIN + routes[kind]
               + name) for kind, name in expected.items()))
    store = LocalScopeStore(workspace)
    consent = ScopeAuthorization(AuthorizationState.GRANTED, "fixture-owner", "local-inventory")
    store.Create(ScopeSnapshot("live", "runtime-console", consent, targets=targets, allow=targets))
    policy = parent / "policy.json"
    policy.write_text(json.dumps({"policy_id": "read-configuration", "revision": 0,
        "maximum_impact": "SAFE", "max_authorization_seconds": 30, "permissions": [{
            "capability_id": "runtime.kubernetes.configuration", "adapter_id": "runtime.kubernetes",
            "maximum_impact": "SAFE", "granted_privileges": []}]}), encoding="utf-8")
    model = LocalModelStore(workspace).Open()
    objects = {row.Reference(): row.attributes for row in model.objects}
    owners = {objects[edge.target_reference]["resource_uid"]: edge.target_reference
              for edge in model.relations if edge.source_reference == cluster.Reference()
              and edge.attributes.get("association") == "declared-cluster-resource"}
    assert set(owners) == {row["metadata"]["uid"] for row in resources}, (
        "The model assigned a selected resource to the wrong cluster"
    )
    receipts = {}

    for resource in resources:
        meta, kind = resource["metadata"], resource["kind"]
        assert meta["namespace"] == _NAMESPACE, "The test selected a different namespace"
        status, result = Console(parent, ["runtime", "observe-kubernetes-resource", str(workspace),
            "--cluster", cluster.Reference(), "--kind", kind, "--namespace", _NAMESPACE, "--name",
            meta["name"], "--scope", "live", "--context", "owned-here", "--kubeconfig",
            str(directory / "reader.json"), "--policy", str(policy), "--evidence",
            summary["evidence_id"], "--configuration", "--json"])
        assert status == 0, (f"{phase} {kind} observation returned exit {status} "
                             f"({result.get('failure')})")
        row = result["observation"]
        assert (row["resource_uid"], row["resource_version"], row["matches_saved_version"]) == (
            meta["uid"], meta["resourceVersion"], True), "The live and saved resource bases differ"
        assert (row["source_manifest"], row["source_sha256"]) == (summary["evidence_id"], digest), (
            "The live observation lost its exact original"
        )
        spec = resource["spec"] if kind == "Pod" else resource["spec"]["template"]["spec"]
        config = row["configuration"]
        declaration, = config["containers"]
        recorded, = spec["containers"]
        assert (declaration["name"], declaration["configured_image"], config["service_account"]
                ) == ("idle", recorded["image"], spec["serviceAccountName"]), (
            "The installed consumer changed the declared image or account"
        )
        assert all(declaration[key] == recorded["securityContext"][key] for key in
                   ("privileged", "allowPrivilegeEscalation", "readOnlyRootFilesystem",
                    "runAsNonRoot")), "The security-context projection differs from its source"

        if kind == "Pod":
            assert config["reported_pod_phase"] == phase, "The live Pod reported a different phase"

        child, = [objects[edge.target_reference] for edge in model.relations if
                  edge.source_reference == owners[meta["uid"]] and
                  edge.attributes.get("association") == "declared-container"]
        assert (child["container_name"], child["configured_image"], child["effective_privileges"]
                ) == ("idle", recorded["image"], None), "The model lost the configured relationship"
        receipts[kind] = {"uid": row["resource_uid"], "resource_version": row["resource_version"],
                          "response_sha256": row["response_sha256"]}

    source.unlink()
    moved = workspace.rename(parent / "relocated")
    report = parent / "report.json"
    status, result = Console(parent, ["report", "export", str(moved), "--format", "json",
                                      "--output", str(report), "--json"])
    assert status == 0 and result["output_published"], "The relocated report was not written"
    exported = json.loads(report.read_bytes())
    integrity = exported["evidence_integrity"]
    assert exported["model"] == model.ToDict(), "The relocated report must preserve all model rows"
    assert exported["scan_completeness"] == "not-assessed", "Inventory alone has no scan verdict"
    assert integrity["unverified_count"] == 0 and [record["sha256"] for record in
        integrity["checked_references"]] == [digest], "The report lost its original evidence"

    return {"runtime": runtime, "original_sha256": digest, "manifest": summary["evidence_id"],
            "resources": receipts, "report_sha256": hashlib.sha256(report.read_bytes()).hexdigest()}


def test_InstalledRelationshipsOnOwnedNode(tmp_path):
    """Exercise both real states and write only the verified projections to a local receipt."""

    config = Path(os.environ["FUZZY1337_OWNED_K3S_CONFIG"]).resolve(strict=True)
    output = Path(os.environ["FUZZY1337_OWNED_K3S_RECEIPT"])
    assert not output.exists(), "Use a fresh destination for each run"
    assert Path(fuzzy1337.__file__).resolve().is_relative_to(Path(sysconfig.get_path("purelib"))), (
        "Use the installed distribution"
    )
    with tempfile.TemporaryDirectory(dir=tmp_path) as selected:
        directory = Path(selected)

        with Prepare(directory, config) as version:
            raw = (directory / "cri.json").read_bytes()
            oracle = json.loads(raw)
            cases = {}

            for phase in ("Running", "Pending"):
                parent = tmp_path / phase
                parent.mkdir()
                cases[phase] = VerifyCase(directory, parent, phase, oracle)

    receipt = {"schema_version": 1, "server_version": version, "fixture_cleaned": True,
               "replacement_namespace_preserved": True,
               "cri_source_sha256": hashlib.sha256(raw).hexdigest(), "cases": cases}
    output.write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n", encoding="utf-8")
