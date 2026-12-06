# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify the installed CLI on an operator-started local Kubernetes fixture and save its receipt."""

from __future__ import annotations

import hashlib
import json
import os
import sysconfig
import tempfile
from dataclasses import replace
from pathlib import Path

import fuzzy1337
from fuzzy1337.scope import (
    AuthorizationState,
    LocalScopeStore,
    ScopeAuthorization,
    ScopeSnapshot,
    Target,
    TargetKind,
)
from tests.e2e.test_runtime_cli import Console, ConsoleContext, Import
from tests.functional.owned_kubernetes_control_plane import (
    CONTEXT,
    READER,
    LocalApi,
    OwnControlPlane,
)

_NAMESPACE = "owned-inventory"
_RBAC = "rbac.authorization.k8s.io"
_NETWORK = "networking.k8s.io"
_CANARY = "fixture-env-annotation-value"
_IMAGE = "example.invalid/fixture:one"
_EXTRA_IMAGE = "example.invalid/second:one"
_CASES = (
    ("Namespace", "", "namespaces", _NAMESPACE, False),
    ("ServiceAccount", "", "serviceaccounts", "owned-account", True),
    ("Deployment", "apps", "deployments", "owned-demo", True),
    ("Pod", "", "pods", "owned-pod", True),
    ("Service", "", "services", "owned-service", True),
    ("NetworkPolicy", _NETWORK, "networkpolicies", "owned-policy", True),
    ("Ingress", _NETWORK, "ingresses", "owned-ingress", True),
    ("Role", _RBAC, "roles", "owned-role", True),
    ("RoleBinding", _RBAC, "rolebindings", "owned-binding", True),
    ("ClusterRole", _RBAC, "clusterroles", "owned-reader", False),
    ("ClusterRoleBinding", _RBAC, "clusterrolebindings", "owned-reader", False),
)
_PODS = f"/api/v1/namespaces/{_NAMESPACE}/pods"


def Route(group, resource, name, namespaced):
    """Describe the expected Kubernetes wire route independently of the product's route builder."""

    prefix = f"/apis/{group}/v1" if group else "/api/v1"
    scope = f"/namespaces/{_NAMESPACE}" if namespaced else ""

    return f"{prefix}{scope}/{resource}/{name}"


def Pod(image):
    """Declare one synthetic container, an owned service account and no mounted account token."""

    return {"containers": [{"name": "app", "image": image}], "serviceAccountName": "owned-account",
            "automountServiceAccountToken": False}


def CreateResources(api: LocalApi) -> bytes:
    """Create exactly named objects and a least-privilege reader inside the disposable API."""

    workload = {"selector": {"matchLabels": {"app": "owned-demo"}}, "replicas": 2,
                "template": {"metadata": {"labels": {"app": "owned-demo"}}, "spec": Pod(_IMAGE)}}
    backend = {"service": {"name": "owned-service", "port": {"number": 5555}}}
    facts = {"Namespace": {}, "ServiceAccount": {"automountServiceAccountToken": False},
             "Deployment": {"spec": workload}, "Pod": {"spec": Pod(_IMAGE)},
             "Service": {"spec": {"clusterIP": "None", "ports": [{"port": 5555}]}},
             "NetworkPolicy": {"spec": {"podSelector": {}, "policyTypes": ["Ingress"]}},
             "Ingress": {"spec": {"defaultBackend": backend}}}

    for kind, group, _, name, namespaced in _CASES:
        meta = {"name": name, **({"namespace": _NAMESPACE} if namespaced else {})}

        if kind in {"Role", "ClusterRole"}:
            rules = [{"apiGroups": [oneGroup], "resources": [resource], "verbs": ["get"],
                      "resourceNames": [oneName]}
                     for _, oneGroup, resource, oneName, scoped in _CASES if scoped == namespaced]

            if namespaced:
                rules.extend([{"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]},
                              {"apiGroups": ["apps"], "resources": ["deployments/scale"],
                               "resourceNames": ["owned-demo"], "verbs": ["get"]}])

            content = {"rules": rules}

        elif kind in {"RoleBinding", "ClusterRoleBinding"}:
            role = "Role" if namespaced else "ClusterRole"
            content = {"roleRef": {"apiGroup": _RBAC, "kind": role,
                                   "name": "owned-role" if namespaced else "owned-reader"},
                       "subjects": [{"kind": "User", "apiGroup": _RBAC, "name": READER}]}

        else:
            content = facts[kind]

        api.Kubectl("create", "-f", "-", payload={"apiVersion": group + "/v1" if group else "v1",
                    "kind": kind, "metadata": meta, **content})

    extra = Pod(_EXTRA_IMAGE)
    extra["containers"][0]["env"] = [{"name": "FIXTURE", "value": _CANARY}]
    api.Kubectl("create", "-f", "-", payload={"apiVersion": "v1", "kind": "Pod", "metadata": {
        "name": "second-pod", "namespace": _NAMESPACE, "annotations": {"sample": _CANARY}},
        "spec": extra})

    return api.Kubectl("get", "--raw", f"/apis/apps/v1/namespaces/{_NAMESPACE}/deployments"
                       "?fieldSelector=metadata.name%3Downed-demo")


def AuditInventory(api: LocalApi, root: Path) -> dict:
    """Match installed command outputs to original evidence and completed server audit records."""

    original = CreateResources(api)
    context = ConsoleContext(root, profile="kubernetes-list")
    workspace, _, cluster, _, source = context
    source.write_bytes(original)
    status, imported = Import(root, context, profile="kubernetes-list")
    assert status == 0, "CLI failed to import the API server's unmodified DeploymentList"
    routes = [Route(*case[1:]) for case in _CASES]
    lists = [f"{_PODS}?limit={size}" for size in (1, 8)]
    scale = f"/apis/apps/v1/namespaces/{_NAMESPACE}/deployments/owned-demo/scale"
    targets = (Target(TargetKind.IP, "127.0.0.1"),
               *(Target(TargetKind.URL, api.url + route) for route in [*routes, *lists, scale]))
    store = LocalScopeStore(workspace)
    current = store.Create(ScopeSnapshot("live", "runtime-console",
        ScopeAuthorization(AuthorizationState.GRANTED, "owned-operator", "inventory"),
        targets=targets, allow=targets))
    policy = root / "policy.json"
    permissions = [{"capability_id": "runtime.kubernetes." + capability,
                    "adapter_id": "runtime.kubernetes",
                    "maximum_impact": "SAFE", "granted_privileges": []}
                   for capability in ("metadata", "configuration", "inventory", "scale")]
    policy.write_text(json.dumps({"policy_id": "owned", "revision": 0, "maximum_impact": "SAFE",
                                  "permissions": permissions, "max_authorization_seconds": 30}))
    common = [str(workspace), "--cluster", cluster.Reference(), "--kubeconfig",
              str(root / "reader.json"), "--context", CONTEXT, "--policy", str(policy),
              "--scope", "live", "--json"]
    named = ["runtime", "observe-kubernetes-resource", *common]
    inventory = ["runtime", "inventory-kubernetes-namespace", *common, "--namespace", _NAMESPACE,
                 "--kind", "Pod"]
    identities = {}
    configs = {}
    saved = json.loads(original)["items"][0]["metadata"]

    for selection in ([], ["--configuration"]):
        for kind, _, _, name, namespaced in _CASES:
            args = [*named, "--kind", kind, "--name", name, *selection]

            if namespaced:
                args.extend(["--namespace", _NAMESPACE])

            if kind == "Deployment":
                args.extend(["--evidence", imported["evidence_id"]])

            status, result = Console(root, args)
            assert status == 0, (kind, selection, result.get("failure"))
            row = result["observation"]
            identity = (row["resource_uid"], row["resource_version"])
            assert row["kind"] == kind and row["name"] == name and all(identity), "Wrong identity"
            assert _CANARY not in json.dumps(result), "Raw private fields entered the named result"

            if selection:
                assert identity == identities[kind], "Metadata and configuration differ"
                configs[kind] = row["configuration"]

            else:
                identities[kind] = identity
                assert "configuration" not in row, "Metadata-only read returned configuration"

            if kind == "Deployment":
                assert row["matches_saved_version"] is True, "Saved Deployment version changed"
                assert identity == (saved["uid"], saved["resourceVersion"]), "Wrong UID/RV"

    assert configs["Pod"]["reported_pod_phase"] == "Pending", "The fixture has no running kubelet"
    assert all(configs[kind]["containers"][0]["configured_image"] == _IMAGE
               for kind in ("Deployment", "Pod")), "Configured image changed"
    assert configs["Namespace"]["phase"] == "Active", "Expected an active namespace"
    assert configs["Service"]["type"] == "ClusterIP", "Expected the fixture's service type"
    assert configs["Service"]["ports"][0]["port"] == 5555, "Expected the fixture's port"
    assert configs["ServiceAccount"]["automountServiceAccountToken"] is False, "Wrong token policy"
    assert configs["NetworkPolicy"]["policy_types"] == ["Ingress"], "Wrong direction declaration"
    assert configs["Ingress"]["rules_count"] is None, "Omitted rules must stay unknown"
    assert len(configs["Role"]["rules"]) == 10, "Unexpected number of namespaced rules"
    assert len(configs["ClusterRole"]["rules"]) == 3, "Unexpected number of cluster rules"
    assert all(configs[kind]["subject_counts"]["User"] == 1
               for kind in ("RoleBinding", "ClusterRoleBinding")), "Invalid subject count"
    assert READER not in json.dumps(configs), "Subject names entered the public output"
    requests = [("get", route, 200) for route in routes] * 2
    assert api.ReaderRequests() == requests, "Named command and wire audit disagree"
    outcomes = []

    for size, options in ((1, []), (8, []), (8, ["--configuration"])):
        status, result = Console(root, [*inventory, "--limit", str(size), *options])
        assert status == 0 and _CANARY not in json.dumps(result), "Page refused or leaked input"
        page = result["observation"]
        assert page["complete"] is (size == 8), "Continuation flag did not match the fixture"
        assert len(page["resources"]) == min(size, 2), "Page lost or invented a resource"

        if options:
            images = {row["name"]: row["configuration"]["containers"][0]["configured_image"]
                      for row in page["resources"]}
            assert images == {"owned-pod": _IMAGE, "second-pod": _EXTRA_IMAGE}, "Wrong image"

        outcomes.append({"limit": size, "complete": page["complete"],
                         "resources": len(page["resources"]), "configuration": bool(options)})
        requests.append(("list", f"{_PODS}?limit={size}", 200))

    assert api.ReaderRequests() == requests, "The client followed pagination or issued extra GETs"
    status, rollout = Console(root, ["runtime", "review-kubernetes-rollout", str(workspace),
        "--evidence", imported["evidence_id"], "--kubeconfig", str(root / "reader.json"),
        "--context", CONTEXT, "--scope", "live", "--policy", str(policy), "--namespace", _NAMESPACE,
        "--deployment", "owned-demo", "--json"])
    assert status == 0, "Installed rollout CLI refused the admitted scale selection"
    currentScale = rollout["inventory"]["live_scale"]
    assert currentScale["resource_uid"] == saved["uid"], "Scale came from a different workload"
    assert currentScale["resource_version"] == currentScale["saved_resource_version"] == (
        saved["resourceVersion"]
    ), "Scale and Deployment versions differ without an update"
    assert currentScale["matches_saved_version"] is True, "Wrong opaque version comparison"
    assert (currentScale["desired_replicas"], currentScale["reported_replicas"]) == (2, 0), (
        "The unstarted Deployment should have two desired replicas and zero reported replicas"
    )
    requests.append(("get", scale, 200))
    foreign = named.copy()
    foreign[foreign.index("--context") + 1] = "unselected"

    for args in ([*named, "--kind", "Secret", "--name", "owned-demo", "--namespace", _NAMESPACE],
                 [*foreign, "--kind", "Pod", "--name", "owned-pod", "--namespace", _NAMESPACE],
                 [*named, "--kind", "Pod", "--name", "owned-pod", "--namespace", "off-scope"]):
        assert Console(root, args)[0] == 4, "An unsupported or unregistered selection was admitted"

    revoked = replace(current.authorization, state=AuthorizationState.REVOKED)
    store.Save(replace(current, authorization=revoked))
    assert Console(root, [*inventory, "--limit", "8"])[0] == 4, "Revoked grant was admitted"
    assert api.ReaderRequests() == requests, "Denied commands contacted the API"

    return {"schema_version": 1, "server_version": json.loads(api.Kubectl("get", "--raw",
            "/version"))["gitVersion"], "kubelet_present": False, "pod_phase": "Pending",
            "deployment_source_sha256": hashlib.sha256(original).hexdigest(),
            "object_identities": {kind: {"uid": uid, "resource_version": version}
                                  for kind, (uid, version) in identities.items()},
            "verified_configuration_kinds": list(configs), "namespace_pages": outcomes,
            "named_requests": 22, "list_requests": 3, "scale_requests": 1,
            "scale": {"desired": 2, "reported": 0, "uid_matches_original": True,
                      "saved_version": currentScale["saved_resource_version"],
                      "live_version": currentScale["resource_version"]},
            "denied_commands": 4,
            "denied_requests": 0, "synthetic_canary_disclosed": False}


def test_InstalledInventoryAgainstOwnedKubernetesApi():
    """Publish an allowlisted receipt only after checks pass and the local fixture is removed."""

    assert Path(fuzzy1337.__file__).resolve().is_relative_to(Path(sysconfig.get_path("purelib"))), (
        "Run the native check against a non-editable installed wheel"
    )
    binaries = Path(os.environ["FUZZY1337_KUBERNETES_TEST_BIN"]).resolve()
    output = Path(os.environ["FUZZY1337_KUBERNETES_TEST_RECEIPT"])
    assert not output.exists(), "Use a fresh receipt path for every local acceptance run"

    with tempfile.TemporaryDirectory(prefix="owned-kubernetes-") as directory:
        root = Path(directory).resolve()

        with OwnControlPlane(root, binaries) as api:
            receipt = AuditInventory(api, root)

    assert not root.exists(), "Temporary control-plane material was not removed"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({**receipt, "fixture_cleaned": True}, sort_keys=True,
                                indent=2) + "\n", encoding="utf-8")
