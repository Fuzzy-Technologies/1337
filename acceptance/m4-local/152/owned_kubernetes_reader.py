# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify actual named Pod configuration reads under a single disposable mTLS identity."""

from __future__ import annotations

import hashlib
import json
import os
import sysconfig
import tempfile
import time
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
from tests.functional.owned_kubernetes_control_plane import CONTEXT, READER, OwnControlPlane
from tests.functional.owned_kubernetes_inventory import CreateResources

_NAMESPACE = "owned-inventory"
_PODS = f"/api/v1/namespaces/{_NAMESPACE}/pods"


def WorkspaceDigests(workspace):
    """Fingerprint every persisted workspace file, including original evidence and owner state."""

    return {path.relative_to(workspace): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in workspace.rglob("*") if path.is_file()}


def WaitForDecision(api, name, allowed):
    """Wait for fixture RBAC propagation using an admin review of this one exact named GET."""

    review = {"apiVersion": "authorization.k8s.io/v1", "kind": "SubjectAccessReview", "spec": {
        "user": READER, "groups": ["system:authenticated"], "resourceAttributes": {
            "group": "", "resource": "pods", "verb": "get", "namespace": _NAMESPACE, "name": name}}}
    deadline = time.monotonic() + 10

    while time.monotonic() < deadline:
        result = json.loads(api.Kubectl("create", "-f", "-", "-o", "json", payload=review))

        if result["status"]["allowed"] is allowed and not result["status"].get("evaluationError"):
            return

        time.sleep(0.1)

    raise AssertionError("The fixture authorizer did not reach the expected RBAC decision")


def AuditReader(api, root):
    """Match three installed CLI outcomes with API audit and unchanged retained workspace bytes."""

    original = CreateResources(api)
    context = ConsoleContext(root, profile="kubernetes-list")
    workspace, _, cluster, _, source = context
    source.write_bytes(original)
    status, imported = Import(root, context, profile="kubernetes-list")
    assert status == 0 and imported["evidence_id"], "The original must be acknowledged"
    targets = (Target(TargetKind.IP, "127.0.0.1"),
               *(Target(TargetKind.URL, f"{api.url}{_PODS}/{name}")
                 for name in ("owned-pod", "second-pod")))
    LocalScopeStore(workspace).Create(ScopeSnapshot("live", "runtime-console",
        ScopeAuthorization(AuthorizationState.GRANTED, "owned-operator", "named-pod-configuration"),
        targets=targets, allow=targets))
    policy = root / "policy.json"
    policy.write_text(json.dumps({"policy_id": "owned", "revision": 0, "maximum_impact": "SAFE",
        "permissions": [{"capability_id": "runtime.kubernetes.configuration",
                         "adapter_id": "runtime.kubernetes", "maximum_impact": "SAFE",
                         "granted_privileges": []}], "max_authorization_seconds": 30}))
    args = ["runtime", "observe-kubernetes-resource", str(workspace),
            "--cluster", cluster.Reference(), "--kubeconfig", str(root / "reader.json"),
            "--context", CONTEXT, "--policy", str(policy), "--scope", "live",
            "--kind", "Pod", "--namespace", _NAMESPACE, "--configuration", "--json"]
    basis = WorkspaceDigests(workspace)
    cases = (("granted", "owned-pod", 200), ("outside-named-grant", "second-pod", 403),
             ("binding-revoked", "owned-pod", 403))
    requests = []
    outcomes = []

    for phase, name, code in cases:
        if phase == "binding-revoked":
            api.Kubectl("delete", "rolebinding", "owned-binding", "--namespace", _NAMESPACE)

        route = f"{_PODS}/{name}"
        actual = json.loads(api.Kubectl("get", "--raw", route))
        WaitForDecision(api, name, code == 200)
        status, result = Console(root, [*args, "--name", name])
        requests.append(("get", route, code))
        audit = api.ReaderRequests()
        assert audit == requests, "Reader audit must match every named GET exactly"
        verb, path, httpStatus = audit[-1]
        row = result["observation"]

        if code == 200:
            assert status == 0 and result["status"] == "succeeded" and result["failure"] is None, (
                "The CLI must return a successful configuration read for the admitted Pod"
            )
            assert (row["kind"], row["namespace"], row["name"]) == ("Pod", _NAMESPACE, name), (
                "CLI returned the wrong Pod"
            )
            assert row["resource_uid"] == actual["metadata"]["uid"], "CLI returned the wrong UID"
            assert row["configuration"]["containers"][0]["configured_image"] == (
                actual["spec"]["containers"][0]["image"]
            ), "CLI configuration must identify the admitted Pod image"

        else:
            assert status == 4 and result["status"] == "failed" and row is None, (
                "A denied named GET must fail without an observation"
            )
            assert result["failure"] == "resource-observation", "Expected a bounded CLI refusal"

        assert WorkspaceDigests(workspace) == basis, "A live read changed persisted workspace files"
        outcomes.append({"phase": phase, "name": name, "verb": verb, "path": path,
                         "http_status": httpStatus,
                         "cli_exit": status, "cli_failure": result["failure"],
                         "observation_returned": row is not None})

    return {"schema_version": 1, "server_version": json.loads(api.Kubectl("get", "--raw",
            "/version"))["gitVersion"], "namespace": _NAMESPACE, "identity": READER,
            "source_sha256": hashlib.sha256(original).hexdigest(),
            "workspace_files_verified_unchanged": len(basis), "reader_requests": outcomes}


def test_InstalledNamedPodReadsRespectReaderAuthorization():
    """Check the installed configuration reader against a real allow, deny and revocation."""

    assert Path(fuzzy1337.__file__).resolve().is_relative_to(Path(sysconfig.get_path("purelib"))), (
        "Run the reader check against the non-editable installed wheel"
    )
    binaries = Path(os.environ["FUZZY1337_KUBERNETES_TEST_BIN"]).resolve()
    output = Path(os.environ["FUZZY1337_KUBERNETES_TEST_RECEIPT"])

    with tempfile.TemporaryDirectory(prefix="owned-reader-") as directory:
        root = Path(directory).resolve()

        with OwnControlPlane(root, binaries) as api:
            receipt = AuditReader(api, root)

    assert not root.exists(), "Expected all temporary control-plane material to be removed"
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("x", encoding="utf-8") as receiptFile:
        json.dump({**receipt, "fixture_cleaned": True}, receiptFile, sort_keys=True, indent=2)
        receiptFile.write("\n")
